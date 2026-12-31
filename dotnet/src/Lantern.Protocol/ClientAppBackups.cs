// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>
/// How a server asks what an app's backup holds (<c>limits.app_backup_parts</c>, SPEC.md § 9.5), from the least to the most
/// strict: once it asks more than when the user answered, an app asks again before the next backup (L-9.5-29).
/// </summary>
public enum AppBackupPartsAsked
{
    /// <summary>It takes none of it: offer nothing. A value this version does not know reads so.</summary>
    None,

    /// <summary>Offer it, with nothing ticked.</summary>
    Optional,

    /// <summary>It may be shown ticked, saying that the server proposes it.</summary>
    Proposed,

    /// <summary>Without it, no backup is kept on this server.</summary>
    Required,
}

/// <summary>
/// An app's backup read in part, to restore one kind of data without the rest (SPEC.md § 9.5): random access to what it holds,
/// fetched and opened chunk by chunk, as <see cref="LanternClient.ReadAppBackupAsync"/> gives it. Restore a part only once its
/// digest, read from inside the backup, matches what was read (L-9.5-25). One call at a time.
/// </summary>
public sealed class AppBackupReader
{
    private readonly LanternClient _client;
    private readonly string _url;
    private readonly Expected _expected;
    private readonly AppBackupChunks _chunks;
    private readonly Dictionary<long, byte[]> _opened = [];

    internal AppBackupReader(LanternClient client, string url, Expected expected, AppBackupChunks chunks)
    {
        (_client, _url, _expected, _chunks) = (client, url, expected, chunks);
        _opened[chunks.Count - 1] = chunks.LastChunk;
    }

    /// <summary>The bytes the backup holds.</summary>
    public long Size => _chunks.ContentSize;

    /// <summary>
    /// <paramref name="length"/> bytes from <paramref name="offset"/> of what the backup holds, fewer at its end. Only the
    /// chunks not read yet are asked for, those that follow one another in one request.
    /// </summary>
    /// <exception cref="RefusedBackupException">A chunk does not open, now or in an earlier call: restore nothing of the backup.</exception>
    public async Task<byte[]> ReadAsync(long offset, int length, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        _chunks.ThrowIfRefused();
        if (length == 0 || offset >= Size)
        {
            return [];
        }

        var end = offset + Math.Min(length, Size - offset);
        long first = offset / E2e.ChunkSize, last = (end - 1) / E2e.ChunkSize;
        for (var index = first; index <= last; index++)
        {
            if (_opened.ContainsKey(index))
            {
                continue;
            }

            var stop = index;
            while (stop < last && !_opened.ContainsKey(stop + 1))
            {
                stop++;
            }

            long from = E2e.AppChunkRange(_chunks.Size, index).First, to = E2e.AppChunkRange(_chunks.Size, stop).Last;
            var sealedBytes = await _client.FetchRangeAsync(_url, from, to, _expected, cancellationToken).ConfigureAwait(false);
            for (var n = index; n <= stop; n++)
            {
                var (a, z) = E2e.AppChunkRange(_chunks.Size, n);
                _opened[n] = _chunks.Chunk(n, sealedBytes.AsSpan((int)(a - from), (int)(z - a + 1)));
            }

            index = stop;
        }

        var given = new byte[end - offset];
        for (var index = first; index <= last; index++)
        {
            var start = index * E2e.ChunkSize;
            long a = Math.Max(offset, start), z = Math.Min(end, start + _opened[index].Length);
            _opened[index].AsSpan((int)(a - start), (int)(z - a)).CopyTo(given.AsSpan((int)(a - offset)));
        }

        return given;
    }
}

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
    [GeneratedRegex(@"\A[a-z][a-z0-9_]{0,31}\z", RegexOptions.CultureInvariant)]
    internal static partial Regex AppPartId();

    [GeneratedRegex(@"\A[!-~]([ -~]{0,62}[!-~])?\z", RegexOptions.CultureInvariant)]
    internal static partial Regex AppVersionForm();

    /// <summary>1 to 32 ids of kinds of data, each once, and the app's version (SPEC.md § 9.5).</summary>
    internal static bool AreAppBackupParts(IReadOnlyList<string> parts, string version) =>
        parts.Count is >= 1 and <= 32
        && parts.Distinct(StringComparer.Ordinal).Count() == parts.Count
        && parts.All(p => p is not null && AppPartId().IsMatch(p))
        && AppVersionForm().IsMatch(version);

    private AppBackupPartsAsked PartsAsked => Hello?.Limits?.AppBackupParts switch
    {
        "optional" => AppBackupPartsAsked.Optional,
        "proposed" => AppBackupPartsAsked.Proposed,
        "required" => AppBackupPartsAsked.Required,
        _ => AppBackupPartsAsked.None,
    };

    /// <summary>
    /// How the server asks what an app's backup holds. Where it asks, an app says that the server will read the kinds of data
    /// and the app's version, and names those kinds (L-9.5-27); it asks again before the next backup once the server asks more
    /// than when its user answered (L-9.5-29).
    /// </summary>
    public async Task<AppBackupPartsAsked> AppBackupPartsAsync(CancellationToken cancellationToken = default)
    {
        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        return PartsAsked;
    }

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
    /// (L-9.5-13). Where the server requires to be told what a backup holds, nothing is sent without it: use the overload that
    /// takes the parts.
    /// </remarks>
    /// <param name="homebrew">The app's id.</param>
    /// <param name="sealedBackup">The encrypted backup.</param>
    /// <param name="platform">The platform, the client's by default: one is needed.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <exception cref="DocumentException">The server does not take it (<see cref="AppBackupsOpenAsync"/>), or it is above <c>limits.app_backup_size</c>: nothing was sent.</exception>
    /// <exception cref="RefusedBackupException">It is not encrypted as an app's own backup: nothing was sent.</exception>
    public Task<AppBackup> SendAppBackupAsync(
        string homebrew, ReadOnlyMemory<byte> sealedBackup, string? platform = null, CancellationToken cancellationToken = default) =>
        SendAppBackupAsync(homebrew, sealedBackup, null, null, platform, cancellationToken);

    /// <summary>
    /// Sends an app's own backup as <see cref="SendAppBackupAsync(string, ReadOnlyMemory{byte}, string?, CancellationToken)"/>
    /// does, saying what it holds: give <paramref name="parts"/> and <paramref name="appVersion"/>, both, only once the user
    /// agreed for this server (L-9.5-26). They leave only when <see cref="AppBackupPartsAsync"/> is not
    /// <see cref="AppBackupPartsAsked.None"/>.
    /// </summary>
    /// <remarks>
    /// After a <c>403</c> <c>forbidden</c> the handshake is read again, the server perhaps asking more now.
    /// </remarks>
    /// <param name="homebrew">The app's id.</param>
    /// <param name="sealedBackup">The encrypted backup.</param>
    /// <param name="parts">1 to 32 ids of kinds of data, each once: never a name, a count or a size (L-9.5-30).</param>
    /// <param name="appVersion">The app's version, 1 to 64 printable ASCII characters.</param>
    /// <param name="platform">The platform, the client's by default: one is needed.</param>
    /// <param name="cancellationToken">Stops the call.</param>
    /// <exception cref="DocumentException">As the other overload; or the parts and the version are not what SPEC.md § 9.5 allows, or one is given alone, or the server requires them and there are none: nothing was sent.</exception>
    /// <exception cref="RefusedBackupException">It is not encrypted as an app's own backup: nothing was sent.</exception>
    public async Task<AppBackup> SendAppBackupAsync(
        string homebrew,
        ReadOnlyMemory<byte> sealedBackup,
        IReadOnlyList<string>? parts,
        string? appVersion,
        string? platform = null,
        CancellationToken cancellationToken = default)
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

        // L-9.5-31: both or neither
        var given = parts is not null || appVersion is not null;
        if (given && (parts is null || appVersion is null || !AreAppBackupParts(parts, appVersion)))
        {
            throw new DocumentException("parts", "parts are 1 to 32 ids, each once, with appVersion, 1 to 64 printable characters");
        }

        var asked = PartsAsked;
        if (!given && asked == AppBackupPartsAsked.Required) // L-9.5-28
        {
            throw new DocumentException("app_backups", "the server keeps no backup of an app unless told what kinds of data it holds");
        }

        if (Hello?.Limits?.AppBackupSize is { } most && sealedBackup.Length > most)
        {
            throw new DocumentException("app_backups", Text.Format($"an app's backup is {most} bytes at most on this server, not {sealedBackup.Length}"));
        }

        // The scheme, the key's id and, when the server asks and the user agreed, the parts: nothing else about it (L-9.5-3)
        var body = sealedBackup.ToArray();
        var call = new Call("app backup", path) { Method = "POST", Query = PlatformQuery(platform), Statuses = [200, 201], Body = body };
        call.Headers.Add(("Content-Type", "application/octet-stream"));
        call.Headers.Add(("Content-Digest", Digests.FormatDigest(Digests.Sha256Hex(body))));
        call.Headers.Add(("Lantern-Save-Encryption", E2e.EncryptionHeader(keyId, app: true)));
        if (given && asked != AppBackupPartsAsked.None) // L-9.5-26
        {
            call.Headers.Add(("Lantern-App-Backup-Parts", string.Join(", ", parts!)));
            call.Headers.Add(("Lantern-App-Version", appVersion!));
        }

        try
        {
            return await GetAsync(call, AppBackup.FromJson, cancellationToken).ConfigureAwait(false);
        }
        catch (ProblemException refused) when (refused is { Status: 403, Code: "forbidden" })
        {
            try
            {
                await HandshakeAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (LanternException)
            {
                // best effort: the refusal is what is said
            }

            throw;
        }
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
        var path = CheckAppBackup(homebrew, backup, key);
        var url = await ApiUrlAsync(path, cancellationToken).ConfigureAwait(false) + "?platform=" + Origins.Quote(backup.Platform);
        var sink = new MemorySink(backup.Size);
        await DownloadAsync(url, sink, new Expected(backup.Sha256, backup.Size), resume: false, cancellationToken).ConfigureAwait(false);
        return E2e.Decrypt(key, sink.Bytes, homebrew);
    }

    /// <summary>What is checked of an entry before a byte of its backup is asked for (L-9.5-15); its path.</summary>
    private static string CheckAppBackup(string homebrew, AppBackup backup, SaveKey key)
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

        return path;
    }

    /// <summary>
    /// A backup of <paramref name="homebrew"/> read in part (SPEC.md § 9.5), to restore one kind of data without the rest: the
    /// header and the last chunk are read by ranges and opened (L-9.5-24), then
    /// <see cref="AppBackupReader.ReadAsync"/> gives any bytes of what it holds, fetching the chunks that hold them. The same
    /// is checked before anything is downloaded as by <see cref="OpenAppBackupAsync"/>.
    /// </summary>
    /// <exception cref="RefusedBackupException">It is of another homebrew, scheme or key, no backup has its size, or its header or last chunk does not open.</exception>
    /// <exception cref="UnexpectedResponseException">The server did not give the range asked for.</exception>
    /// <exception cref="IntegrityException">The bytes are of another file than the entry says.</exception>
    public async Task<AppBackupReader> ReadAppBackupAsync(string homebrew, AppBackup backup, SaveKey key, CancellationToken cancellationToken = default)
    {
        var path = CheckAppBackup(homebrew, backup, key);
        var count = E2e.AppChunkCount(backup.Size);
        var url = OnOriginUrl(
            await ApiUrlAsync(path, cancellationToken).ConfigureAwait(false) + "?platform=" + Origins.Quote(backup.Platform), "download");
        var expected = new Expected(backup.Sha256, backup.Size);
        var (start, end) = E2e.AppChunkRange(backup.Size, count - 1);
        byte[] head, last;
        if (count == 1)
        {
            var whole = await FetchRangeAsync(url, 0, end, expected, cancellationToken).ConfigureAwait(false);
            (head, last) = (whole[..E2e.HeaderSize], whole[E2e.HeaderSize..]);
        }
        else
        {
            head = await FetchRangeAsync(url, 0, E2e.HeaderSize - 1, expected, cancellationToken).ConfigureAwait(false);
            last = await FetchRangeAsync(url, start, end, expected, cancellationToken).ConfigureAwait(false);
        }

        return new AppBackupReader(this, url, expected, new AppBackupChunks(key, head, backup.Size, last, homebrew));
    }

    /// <summary>The bytes <paramref name="start"/> to <paramref name="end"/> of the server's file at <paramref name="url"/>, whole in memory.</summary>
    internal async Task<byte[]> FetchRangeAsync(string url, long start, long end, Expected expected, CancellationToken cancellationToken)
    {
        await EnterAsync(FileFamily(url), cancellationToken).ConfigureAwait(false);
        using var response = await AskServerAsync(expected.Sha256, url, start, end, cancellationToken).ConfigureAwait(false);
        CheckRange(Text.Clip(url, 100), response, start, end, expected);
        var length = (int)(end - start + 1);
        var data = await Bodies.ReadAsync(response.Body, length, "file", cancellationToken).ConfigureAwait(false);
        return data.Length == length
            ? data
            : throw new UnexpectedResponseException(Text.Format($"{Text.Clip(url, 100)}: {data.Length} of the {length} bytes asked for"), response.Status);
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
