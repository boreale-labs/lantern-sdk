// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace Lantern.Server;

/// <summary>What a server's owner says of the apps' own backups (SPEC.md § 9.5).</summary>
public enum AppBackupsMode
{
    /// <summary>The family is at 0 (L-9.5-1): what is kept stays, and is given to nobody.</summary>
    Off,

    /// <summary>The accounts with the scope <c>app_backups</c> send, read and erase theirs.</summary>
    Open,

    /// <summary>No new one is taken (L-9.5-22); those kept are listed, given and erased.</summary>
    Closed,
}

/// <summary>The limits of the apps' own backups: the defaults are 8 MiB, 10 and 256 MiB.</summary>
public sealed record AppBackupLimits
{
    /// <summary>The largest one in bytes, 1 to 64 MiB (<c>limits.app_backup_size</c>).</summary>
    public int Size { get; init; } = 8 << 20;

    /// <summary>How many are kept per homebrew, platform and device (<c>limits.app_backups_kept</c>).</summary>
    public int Kept { get; init; } = 10;

    /// <summary>The bytes one account keeps in all: 413 beyond, and nothing is dropped to make room.</summary>
    public long Total { get; init; } = 256L << 20;

    /// <summary>What these limits are not allowed to be, as a field and what it wants; <c>null</c> when they are what SPEC.md allows.</summary>
    internal (string Name, string Detail)? Problem =>
        Size is < 1 << 20 or > Lantern.Limits.MaxAppBackup ? ("app_backups.limits.size", "1 to 64 MiB (SPEC.md § 9.5)")
        : Kept < 1 ? ("app_backups.limits.kept", "1 or more")
        : Total < Size ? ("app_backups.limits.total", "the size of the largest or more")
        : null;
}

/// <summary>A backup of an app, as kept.</summary>
/// <param name="Seq">Its order, which the store gives and never gives again.</param>
/// <param name="Entry">Its document, without the <c>schema</c> a reply adds.</param>
public sealed record StoredAppBackup(long Seq, AppBackup Entry);

/// <summary>
/// Where a server keeps the apps' own backups. It keeps bytes and documents, and has nothing to open them with: the server
/// does the protocol's work (what a backup must begin with, the digests, the limits, the same bytes sent again, the oldest
/// dropped), one request at a time, so a store need not be safe against itself. <see cref="MemoryAppBackups"/> holds them in
/// memory. What a store throws makes the server answer 500.
/// </summary>
public interface IAppBackupStore
{
    /// <summary>The account's backups, of every homebrew, the oldest kept first.</summary>
    ValueTask<IReadOnlyList<StoredAppBackup>> BackupsAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>A backup's bytes, as sent; <c>null</c> when the account has none of that id.</summary>
    ValueTask<LibraryFile?> ArchiveAsync(string user, string backupId, CancellationToken cancellationToken = default);

    /// <summary>Keeps a new backup.</summary>
    ValueTask KeepAsync(string user, AppBackup entry, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>Erases backups of the account, their bytes with them; an id it has not is nothing.</summary>
    ValueTask DropAsync(string user, IReadOnlySet<string> backupIds, CancellationToken cancellationToken = default);

    /// <summary>Erases every backup of an account (SPEC.md § 5.7).</summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>
    /// Erases the parts and versions kept of every backup, of every account; the backups stay (SPEC.md § 9.5). Nothing kept is
    /// no error.
    /// </summary>
    ValueTask ForgetPartsAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// The apps' own backups served: where they are kept, what the server's owner says of them and their limits. Give it to
/// <see cref="ServerOptions.AppBackups"/>.
/// </summary>
/// <param name="Store">Where they are kept.</param>
public sealed record AppBackupOptions(IAppBackupStore Store)
{
    /// <summary>What the server's owner says of them: off until they do. <see cref="LanternServer.AppBackupsMode"/> changes it while the server runs.</summary>
    public AppBackupsMode Mode { get; init; } = AppBackupsMode.Off;

    /// <summary>The limits.</summary>
    public AppBackupLimits Limits { get; init; } = new();

    /// <summary>
    /// How the server asks what each backup holds (<c>limits.app_backup_parts</c>): none by default, which takes none of it and
    /// erases what the store kept, when the server is made (L-9.5-36). <see cref="LanternServer.SetAppBackupPartsAsync"/>
    /// changes it while the server runs.
    /// </summary>
    public AppBackupPartsAsked Parts { get; init; } = AppBackupPartsAsked.None;
}

/// <summary>An <see cref="IAppBackupStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemoryAppBackups : IAppBackupStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, List<(StoredAppBackup Backup, byte[] Data)>> _kept = new(StringComparer.Ordinal);
    private long _seq;

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredAppBackup>> BackupsAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredAppBackup>>(
                _kept.TryGetValue(user, out var held) ? [.. held.Select(h => h.Backup)] : []);
        }
    }

    /// <inheritdoc />
    public ValueTask<LibraryFile?> ArchiveAsync(string user, string backupId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(
                _kept.TryGetValue(user, out var held) && held.Find(h => h.Backup.Entry.BackupId == backupId) is { Backup: not null } found
                    ? LibraryFile.FromBytes(found.Data)
                    : null);
        }
    }

    /// <inheritdoc />
    public ValueTask KeepAsync(string user, AppBackup entry, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (!_kept.TryGetValue(user, out var held))
            {
                _kept[user] = held = [];
            }

            held.Add((new StoredAppBackup(++_seq, entry), data.ToArray()));
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask DropAsync(string user, IReadOnlySet<string> backupIds, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_kept.TryGetValue(user, out var held))
            {
                held.RemoveAll(h => backupIds.Contains(h.Backup.Entry.BackupId));
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _kept.Remove(user);
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetPartsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var held in _kept.Values)
            {
                for (var i = 0; i < held.Count; i++)
                {
                    var (backup, data) = held[i];
                    held[i] = (backup with { Entry = Untold(backup.Entry) }, data);
                }
            }
        }

        return ValueTask.CompletedTask;
    }

    private static AppBackup Untold(AppBackup entry)
    {
        var document = entry.ToJson();
        document.Remove("parts");
        document.Remove("app_version");
        return AppBackup.FromJson(JsonSerializer.SerializeToElement(document));
    }
}
