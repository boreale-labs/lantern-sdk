// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The routes of the apps' own backups (SPEC.md § 9.5): the caller's account's, and nobody else's, administrators included
/// (L-9.5-4).
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The least an app's backup may be: a header, and the tag of an empty chunk.</summary>
    private const int AppBackupLeast = E2e.HeaderSize + E2e.TagSize;

    private volatile AppBackupsMode _appBackupsMode;

    /// <summary>
    /// What the server's owner says of the apps' own backups: off, open, or closed to new ones. It may change while the server
    /// runs, and nothing kept is erased by it.
    /// </summary>
    /// <exception cref="DocumentException">Another mode than <see cref="AppBackupsMode.Off"/> without <see cref="ServerOptions.AppBackups"/>.</exception>
    public AppBackupsMode AppBackupsMode
    {
        get => _appBackupsMode;
        set
        {
            if (value != AppBackupsMode.Off && _appBackups is null)
            {
                throw new DocumentException("app_backups", "the apps' own backups need a store: give app backups");
            }

            _appBackupsMode = value;
        }
    }

    private volatile AppBackupPartsAsked _appBackupParts;

    /// <summary>How the server asks what an app's backup holds (SPEC.md § 9.5): <see cref="SetAppBackupPartsAsync"/> changes it.</summary>
    public AppBackupPartsAsked AppBackupParts => _appBackupParts;

    /// <summary>
    /// Changes how the server asks what an app's backup holds, while it runs. At <see cref="AppBackupPartsAsked.None"/> it takes
    /// none of it, and erases the parts and versions the store kept; the backups stay (L-9.5-36).
    /// </summary>
    /// <exception cref="DocumentException">Another value than <see cref="AppBackupPartsAsked.None"/> without <see cref="ServerOptions.AppBackups"/>.</exception>
    public async Task SetAppBackupPartsAsync(AppBackupPartsAsked asked, CancellationToken cancellationToken = default)
    {
        CheckAsked(asked);
        if (asked != AppBackupPartsAsked.None && _appBackups is null)
        {
            throw new DocumentException("app_backups", "the apps' own backups need a store: give app backups");
        }

        await _appBackupsLock.RunAsync(async () =>
        {
            _appBackupParts = asked;
            if (asked == AppBackupPartsAsked.None && _appBackups is { } apps)
            {
                await apps.Store.ForgetPartsAsync(cancellationToken).ConfigureAwait(false);
            }

            return 0;
        }).ConfigureAwait(false);
    }

    private static void CheckAsked(AppBackupPartsAsked asked)
    {
        if (!Enum.IsDefined(asked))
        {
            throw new DocumentException("app_backups.parts", "none, optional, proposed or required");
        }
    }

    private static string? AskedWord(AppBackupPartsAsked asked) => asked switch
    {
        AppBackupPartsAsked.Optional => "optional",
        AppBackupPartsAsked.Proposed => "proposed",
        AppBackupPartsAsked.Required => "required",
        _ => null,
    };

    /// <summary><c>Lantern-App-Backup-Parts</c> and <c>Lantern-App-Version</c>, both or neither; 400 otherwise (L-9.5-37).</summary>
    private static (IReadOnlyList<string> Parts, string Version)? Told(ServerRequest request)
    {
        string? given = request.Headers["Lantern-App-Backup-Parts"], version = request.Headers["Lantern-App-Version"];
        if (given is null && version is null)
        {
            return null;
        }

        string[] parts = given is null ? [] : [.. given.Split(',').Select(p => p.Trim(' ', '\t'))];
        return version is not null && LanternClient.AreAppBackupParts(parts, version)
            ? (parts, version)
            : throw ServerProblemException.BadRequest(
                "Lantern-App-Backup-Parts is 1 to 32 ids, each once, and goes with Lantern-App-Version, 1 to 64 printable characters (SPEC.md § 9.5).");
    }

    private AppBackupOptions AppBackupsOf() => _appBackups ?? throw NotOffered;

    private static void CheckHomebrew(string homebrew)
    {
        if (!Vocabulary.IsHomebrewId(homebrew))
        {
            throw ServerProblemException.BadRequest("Not a homebrew's id (SPEC.md § 8.1).");
        }
    }

    /// <summary>The account's backups, of a homebrew and a platform when given, the oldest first. Called under the lock of these backups.</summary>
    private async Task<List<StoredAppBackup>> FindAppBackupsAsync(string user, string? homebrew, string? platform, CancellationToken ct) =>
    [
        .. (await AppBackupsOf().Store.BackupsAsync(user, ct).ConfigureAwait(false))
            .Where(b => (homebrew is null || b.Entry.Homebrew == homebrew) && (platform is null || b.Entry.Platform == platform)),
    ];

    private Task<List<StoredAppBackup>> AppBackupsKeptAsync(string user, string? homebrew, string? platform, CancellationToken ct) =>
        _appBackupsLock.RunAsync(() => FindAppBackupsAsync(user, homebrew, platform, ct));

    /// <summary>Erases an account's, whatever the mode (SPEC.md § 5.7, L-5.7-7).</summary>
    private async Task ForgetAppBackupsAsync(string name, CancellationToken ct)
    {
        if (_appBackups is { } apps)
        {
            await _appBackupsLock.RunAsync(async () =>
            {
                await apps.Store.ForgetAsync(name, ct).ConfigureAwait(false);
                return 0;
            }).ConfigureAwait(false);
        }
    }

    /// <summary><c>GET &lt;base&gt;/v1/app-backups?homebrew=&amp;platform=</c>: the newest first.</summary>
    private async Task<ServerReply> AppBackupListAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var homebrew = q.GetValueOrDefault("homebrew");
        if (homebrew is not null)
        {
            CheckHomebrew(homebrew);
        }

        var user = Owner(caller);
        var kept = await AppBackupsKeptAsync(user, homebrew, platform, ct).ConfigureAwait(false);
        var page = AdminPage(q, kept, b => [-b.Seq], Listings.ScopeOf(new JsonArray("app-backups", user, homebrew, platform)));
        return JsonReply(
            request,
            200,
            new AppBackups { Schema = Documents.Schema, Items = [.. page.Items.Select(b => b.Entry)], Total = page.Total, Next = page.Next }.ToJson());
    }

    /// <summary>
    /// <c>POST &lt;base&gt;/v1/app-backups/{homebrew}</c>: keeps a backup as sent (L-9.5-8), once it says it is encrypted and
    /// begins so: what an app sends in clear by mistake is not kept, nor said back (L-9.5-5).
    /// </summary>
    private async Task<ServerReply> AppBackupPostAsync(ServerRequest request, Caller caller, string homebrew, CancellationToken ct)
    {
        var apps = AppBackupsOf();
        var limits = apps.Limits;
        CheckHomebrew(homebrew);
        if (AppBackupsMode != AppBackupsMode.Open)
        {
            throw new ServerProblemException(403, "forbidden", "This server takes no new backup of an app; those it has can be read and erased.");
        }

        var platform = PlatformOf(request, Query(request), required: true) ?? string.Empty;
        var announced = AnnouncedDigest(request);
        var (scheme, keyId) = EncryptionField(request.Headers["Lantern-Save-Encryption"] ?? string.Empty);
        if (scheme != Documents.E2eAppScheme || !KeyIdPattern().IsMatch(keyId))
        {
            throw ServerProblemException.BadRequest(Text.Format(
                $"An app's backup is encrypted on the device: Lantern-Save-Encryption is {Documents.E2eAppScheme}; key_id=<16 hex digits> (SPEC.md § 9.5)."));
        }

        (IReadOnlyList<string> Parts, string Version)? told = null;
        var asked = AppBackupParts;
        if (asked != AppBackupPartsAsked.None) // otherwise ignored (L-9.5-35)
        {
            told = Told(request);
            if (told is null && asked == AppBackupPartsAsked.Required) // L-9.5-33
            {
                throw new ServerProblemException(
                    403, "forbidden", "This server keeps a backup of an app only when it is told what kinds of data it holds: allow it in the app, or update the app.");
            }
        }

        var data = request.Body;
        if (data.Length > limits.Size)
        {
            throw new ServerProblemException(413, "too_large", Text.Format($"An app's backup is {limits.Size} bytes at most here."));
        }

        if (Digests.Sha256Hex(data.Span) != announced)
        {
            throw DigestMismatch("The body does not match its Content-Digest.");
        }

        if (data.Length < AppBackupLeast
            || !data.Span[..8].SequenceEqual(E2e.AppMagic)
            || !data.Span[8..16].SequenceEqual(Convert.FromHexString(keyId)))
        {
            throw ServerProblemException.BadRequest("An app's backup begins with LTNAPP01 and its key id; this one was not kept.");
        }

        var user = Owner(caller);
        var deviceId = caller.DeviceId ?? string.Empty;
        var (entry, first) = await _appBackupsLock.RunAsync(async () =>
        {
            var every = await apps.Store.BackupsAsync(user, ct).ConfigureAwait(false);
            var same = every
                .Select(b => b.Entry)
                .Where(e => e.Homebrew == homebrew && e.Platform == platform && e.DeviceId == deviceId)
                .ToList();
            if (same.Find(e => e.Sha256 == announced) is { } known)
            {
                return (known, false); // the client did not get the answer (L-9.5-9)
            }

            // The oldest of this homebrew, platform and device alone (L-9.5-10)
            var going = same.Take(Math.Max(same.Count + 1 - limits.Kept, 0)).Select(e => e.BackupId).ToHashSet(StringComparer.Ordinal);
            if (data.Length + every.Where(b => !going.Contains(b.Entry.BackupId)).Sum(b => b.Entry.Size) > limits.Total)
            {
                throw new ServerProblemException(
                    413, "too_large", Text.Format($"An account keeps {limits.Total} bytes of apps' backups here: erase some."));
            }

            // Read under the lock: a server set to ask no more since keeps nothing of it
            var kept = AppBackupParts == AppBackupPartsAsked.None ? null : told;
            var made = new AppBackup
            {
                Platform = platform,
                Homebrew = homebrew,
                BackupId = "b_" + Signatures.ToBase64Url(Random(PairingGate().Auth.Entropy, 9)),
                Created = ServerTime.FormatRfc3339(Now()),
                Size = data.Length,
                Sha256 = announced,
                Device = string.IsNullOrEmpty(caller.Device) ? deviceId : caller.Device,
                DeviceId = deviceId,
                Encryption = new AppEncryption { Scheme = Documents.E2eAppScheme, KeyId = keyId },
                Parts = kept?.Parts,
                AppVersion = kept?.Version,
            };
            await apps.Store.KeepAsync(user, made, data, ct).ConfigureAwait(false);
            if (going.Count > 0)
            {
                await apps.Store.DropAsync(user, going, ct).ConfigureAwait(false);
            }

            return (made, true);
        }).ConfigureAwait(false);
        return JsonReply(request, first ? 201 : 200, Docs.Replied(entry.ToJson()));
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/app-backups/{homebrew}</c>: every one of a homebrew's, from every device; 204 even when there was none.</summary>
    private async Task<ServerReply> AppBackupsEraseAsync(ServerRequest request, Caller caller, string homebrew, CancellationToken ct)
    {
        CheckHomebrew(homebrew);
        var platform = PlatformOf(request, Query(request), required: false);
        var user = Owner(caller);
        return await _appBackupsLock.RunAsync(async () =>
        {
            var gone = (await FindAppBackupsAsync(user, homebrew, platform, ct).ConfigureAwait(false))
                .Select(b => b.Entry.BackupId)
                .ToHashSet(StringComparer.Ordinal);
            if (gone.Count > 0)
            {
                await AppBackupsOf().Store.DropAsync(user, gone, ct).ConfigureAwait(false);
            }

            return NoContent(request);
        }).ConfigureAwait(false);
    }

    /// <summary><c>GET</c>, <c>HEAD</c> and <c>DELETE &lt;base&gt;/v1/app-backups/{homebrew}/{backup_id}</c>.</summary>
    private async Task<ServerReply> AppBackupOneAsync(ServerRequest request, Caller caller, string homebrew, string id, CancellationToken ct)
    {
        CheckHomebrew(homebrew);
        var platform = PlatformOf(request, Query(request), required: false);
        var user = Owner(caller);
        var store = AppBackupsOf().Store;
        return await _appBackupsLock.RunAsync(async () =>
        {
            var gone = ServerProblemException.NotFound("No such backup.");
            if (!(await FindAppBackupsAsync(user, homebrew, platform, ct).ConfigureAwait(false)).Exists(b => b.Entry.BackupId == id))
            {
                throw gone;
            }

            if (request.Method == "DELETE")
            {
                await store.DropAsync(user, new HashSet<string>(StringComparer.Ordinal) { id }, ct).ConfigureAwait(false);
                return NoContent(request);
            }

            return ServeFile(request, await store.ArchiveAsync(user, id, ct).ConfigureAwait(false) ?? throw gone);
        }).ConfigureAwait(false);
    }
}
