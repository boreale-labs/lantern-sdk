// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>Which of the account's own backups of its apps <see cref="LanternClient.AppBackupsAsync"/> asks for.</summary>
public sealed record AppBackupsOptions
{
    /// <summary>Only those of the homebrew of this id.</summary>
    public string? Homebrew { get; init; }

    /// <summary>Only those of this platform: the client's own by default, or every one's when it has none.</summary>
    public string? Platform { get; init; }

    /// <summary>The page.</summary>
    public AdminList List { get; init; } = new();
}

/// <summary>
/// An app's own backups (SPEC.md § 9.5, scope <c>app_backups</c>): what a homebrew holds of its user, always encrypted on the
/// device with a <see cref="SaveKey"/>, kept on a server that cannot read it.
/// </summary>
public sealed partial class LanternClient
{
    /// <summary>Where the backups of a homebrew are, or one of them.</summary>
    private static string AppBackupPath(string homebrew, string? backupId = null)
    {
        ArgumentNullException.ThrowIfNull(homebrew);
        if (!Vocabulary.IsHomebrewId(homebrew))
        {
            throw new DocumentException("homebrew", "not a homebrew's id");
        }

        var path = "/app-backups/" + Origins.Quote(homebrew);
        if (backupId is null)
        {
            return path;
        }

        // `.` and `..` would name another route
        return Vocabulary.CoreIdPattern().IsMatch(backupId) && backupId is not ("." or "..")
            ? path + "/" + Origins.Quote(backupId)
            : throw new DocumentException("backup_id", "not a backup's id");
    }

    /// <summary>One page of the account's own backups of its apps, the newest first.</summary>
    public Task<AppBackups> AppBackupsAsync(AppBackupsOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AppBackupsOptions();
        var call = AdminCall("app backups", "/app-backups", options.List);
        if (options.Homebrew is { } homebrew)
        {
            _ = AppBackupPath(homebrew);
            call.Query.Insert(0, ("homebrew", homebrew));
        }

        call.Query.InsertRange(0, PlatformQuery(options.Platform));
        return GetAsync(call, AppBackups.FromJson, cancellationToken);
    }

    /// <summary>All of them, page by page, as they come.</summary>
    public IAsyncEnumerable<AppBackup> AllAppBackupsAsync(AppBackupsOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new AppBackupsOptions();
        return AdminPages<AppBackups, AppBackup>(
            "app backups", options.List, (l, c) => AppBackupsAsync(options with { List = l }, c), p => (p.Items, p.Next), cancellationToken);
    }

    /// <summary>
    /// Whether an app may send its backups here: <c>false</c> where the server does not offer them, and where it is closed to
    /// new ones (<c>OffersAsync("app_backups")</c> is then <c>true</c>: those it has can still be read and erased).
    /// </summary>
    public async Task<bool> AppBackupsOpenAsync(CancellationToken cancellationToken = default) =>
        await OffersAsync("app_backups", cancellationToken).ConfigureAwait(false) && Hello?.Limits?.AppBackupsNew != false;

    /// <summary>
    /// Sends an app's own backup, which <see cref="E2e.Encrypt"/> sealed for this <paramref name="homebrew"/>: this never takes
    /// the content nor the key. After a cut, send the same bytes again, never a new encryption of the content: the server
    /// answers with the backup it has (L-9.5-9).
    /// </summary>
    /// <remarks>
    /// An app asks its user before the first one, naming the server (L-9.5-12), and puts no token and no key in it
    /// (L-9.5-13).
    /// </remarks>
    /// <param name="homebrew">The app's id.</param>
    /// <param name="sealedBackup">The encrypted backup.</param>
    /// <param name="platform">The platform, the client's by default: one is needed.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <exception cref="DocumentException">The server does not take it (<see cref="AppBackupsOpenAsync"/>), or it is above <c>limits.app_backup_size</c>: nothing was sent.</exception>
    /// <exception cref="RefusedBackupException">It is not encrypted as an app's own backup: nothing was sent.</exception>
    public async Task<AppBackup> SendAppBackupAsync(
        string homebrew, ReadOnlyMemory<byte> sealedBackup, string? platform = null, CancellationToken cancellationToken = default)
    {
        var path = AppBackupPath(homebrew);
        if (platform is null && _options.Platform is null)
        {
            throw new DocumentException("platform", "an app's backup needs a platform (SPEC.md § 4.3)");
        }

        if (!await OffersAsync("app_backups", cancellationToken).ConfigureAwait(false))
        {
            throw new DocumentException("app_backups", "the server does not offer this account the apps' own backups");
        }

        if (!await AppBackupsOpenAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new DocumentException("app_backups", "the server takes no new backup of an app; those it has can be read and erased");
        }

        var keyId = E2e.KeyIdOf(sealedBackup.Span, app: true);
        if (sealedBackup.Length < E2e.HeaderSize + E2e.TagSize)
        {
            throw new RefusedBackupException("not a whole encrypted backup");
        }

        if (Hello?.Limits?.AppBackupSize is { } most && sealedBackup.Length > most)
        {
            throw new DocumentException("app_backups", Text.Format($"an app's backup is {most} bytes at most on this server, not {sealedBackup.Length}"));
        }

        // The scheme and the key's id, and nothing else about it (L-9.5-3)
        var body = sealedBackup.ToArray();
        var call = new Call("app backup", path) { Method = "POST", Query = PlatformQuery(platform), Statuses = [200, 201], Body = body };
        call.Headers.Add(("Content-Type", "application/octet-stream"));
        call.Headers.Add(("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(body))));
        call.Headers.Add(("Lantern-Save-Encryption", E2e.EncryptionHeader(keyId, app: true)));
        return await GetAsync(call, AppBackup.FromJson, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// What a backup of <paramref name="homebrew"/> holds: its key's id is compared before anything is downloaded (L-9.5-15),
    /// its bytes are checked against its <c>size</c> and <c>sha256</c>, then opened with <paramref name="key"/>. An app asks its
    /// user before it replaces what the device holds (L-9.5-18).
    /// </summary>
    /// <exception cref="RefusedBackupException">It is of another homebrew, scheme or key, or does not open whole: nothing of it is given.</exception>
    /// <exception cref="IntegrityException">The bytes are not those the entry says.</exception>
    public async Task<byte[]> OpenAppBackupAsync(string homebrew, AppBackup backup, SaveKey key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backup);
        ArgumentNullException.ThrowIfNull(key);
        var path = AppBackupPath(homebrew, backup.BackupId);
        if (backup.Homebrew != homebrew)
        {
            throw new RefusedBackupException("a backup of another homebrew");
        }

        if (backup.Encryption.Scheme != Documents.E2eAppScheme)
        {
            throw new RefusedBackupException("not a backup encrypted with " + Documents.E2eAppScheme);
        }

        if (backup.Encryption.KeyId != key.KeyId)
        {
            throw new RefusedBackupException(Text.Format($"a backup of the key {Text.Clip(backup.Encryption.KeyId, 32)}, not of {key.KeyId}"));
        }

        if (backup.Size is < 0 or > Limits.MaxAppBackup)
        {
            throw new RefusedBackupException(Text.Format($"an app's backup is {Limits.MaxAppBackup} bytes at most"));
        }

        var url = await ApiUrlAsync(path, cancellationToken).ConfigureAwait(false) + "?platform=" + Origins.Quote(backup.Platform);
        var sink = new MemorySink(backup.Size);
        await DownloadAsync(url, sink, new Expected(backup.Sha256, backup.Size), resume: false, cancellationToken).ConfigureAwait(false);
        return E2e.Decrypt(key, sink.Bytes, homebrew);
    }

    /// <summary>Erases a backup.</summary>
    /// <exception cref="ProblemException"><see cref="ProblemKind.NotFound"/>: there is none.</exception>
    public Task DeleteAppBackupAsync(AppBackup backup, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(backup);
        return AdminDeleteAsync("app backup", AppBackupPath(backup.Homebrew, backup.BackupId), PlatformQuery(backup.Platform), cancellationToken);
    }

    /// <summary>
    /// Erases every backup the account has of a homebrew, from every device: on <paramref name="platform"/>, the client's own
    /// by default, or on all when it has none. No error when there was none.
    /// </summary>
    public Task DeleteAppBackupsAsync(string homebrew, string? platform = null, CancellationToken cancellationToken = default) =>
        AdminDeleteAsync("app backups", AppBackupPath(homebrew), PlatformQuery(platform), cancellationToken);
}
