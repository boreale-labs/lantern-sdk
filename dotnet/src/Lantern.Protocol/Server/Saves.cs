// SPDX-License-Identifier: MIT

using System.Text.Json;

namespace Lantern.Server;

/// <summary>
/// The limits of save backups, announced in the handshake (SPEC.md § 4.2, § 9): the defaults are 8 MiB, 1 GiB, 10,
/// 1 MiB and 24 hours.
/// </summary>
public sealed record SaveLimits
{
    /// <summary>The largest save sent in one request (<c>limits.save_body</c>).</summary>
    public int Body { get; init; } = 8 << 20;

    /// <summary>The largest save at all (<c>limits.save_size</c>).</summary>
    public long Size { get; init; } = 1L << 30;

    /// <summary>The backups kept per title, platform and account (<c>limits.saves_kept_per_title</c>).</summary>
    public int Kept { get; init; } = 10;

    /// <summary>
    /// The most bytes an account's backups take in all (<c>limits.saves_total_size</c>, SPEC.md § 9.6), never below
    /// <see cref="Size"/>: a smaller value counts as <see cref="Size"/>. A backup beyond it gets 413 and drops nothing.
    /// </summary>
    public long TotalSize { get; init; } = 2L << 30;

    /// <summary>The bound as it is held to.</summary>
    internal long Total => Math.Max(TotalSize, Size);

    /// <summary>An upload's <c>chunk_size</c>.</summary>
    public int Chunk { get; init; } = 1 << 20;

    /// <summary>How long an upload may take before it is gone, seconds.</summary>
    public int Upload { get; init; } = 24 * 3600;

    /// <summary>What these limits are not allowed to be, as a field and what it wants; <c>null</c> when they are what SPEC.md allows and the server can read.</summary>
    internal (string Name, string Detail)? Problem =>
        Body < 1 || Body > Size ? ("saves.limits.body", "1 byte to the size of the largest save")
        : Kept < 1 ? ("saves.limits.kept", "1 or more")
        : Chunk < 1 || Chunk > Size ? ("saves.limits.chunk", "1 byte to the size of the largest save")
        : Upload < 1 ? ("saves.limits.upload", "a lifetime above zero")
        : null;
}

/// <summary>
/// A resumable upload (SPEC.md § 9.3): the account that opened it, the backup it makes (its platform, title and fields,
/// with the <c>size</c> and <c>sha256</c> announced; its <c>save_id</c> and <c>created</c> are given when it ends),
/// when it is gone, and how many bytes the store holds.
/// </summary>
/// <param name="Id">Its id (<c>u_…</c>).</param>
/// <param name="User">The account.</param>
/// <param name="Save">The backup it makes.</param>
/// <param name="Expires">When it is gone, Unix seconds.</param>
public sealed record UploadSession(string Id, string User, Save Save, long Expires)
{
    /// <summary>How many bytes the store holds now.</summary>
    public long Offset { get; init; }

    /// <summary>The device that opened it, kept by an <see cref="ISaveLineageStore"/> and never told to a client.</summary>
    public string? DeviceId { get; init; }
}

/// <summary>
/// What a store of saves also implements to keep what each backup was made from (SPEC.md § 9.6): the server then says
/// <c>limits.save_lineage</c>. It is optional: without it, <c>parents</c> and <c>sealed</c> are ignored, as by an older
/// server, and the oldest backups beyond the limit per title are dropped. Such a store gives back the
/// <see cref="Save.Parents"/> and <see cref="Save.Sealed"/> of every backup and upload, the
/// <see cref="UploadSession.DeviceId"/> of every upload, and remembers which device sent each backup until it is dropped.
/// The server keeps through these two calls in place of <see cref="ISaveStore.KeepAsync"/> and
/// <see cref="ISaveStore.KeepUploadAsync"/>. <see cref="MemorySaves"/> and <see cref="FileSaves"/> implement it.
/// </summary>
public interface ISaveLineageStore : ISaveStore
{
    /// <summary>As <see cref="ISaveStore.KeepAsync"/>, with the device that sent it.</summary>
    ValueTask KeepSentAsync(string user, Save save, string? deviceId, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>As <see cref="ISaveStore.KeepUploadAsync"/>, with the device that opened the upload.</summary>
    ValueTask KeepSentUploadAsync(string id, Save save, string? deviceId, CancellationToken cancellationToken = default);

    /// <summary>The device that sent each of the account's backups, by <c>save_id</c>; one not known is absent.</summary>
    ValueTask<IReadOnlyDictionary<string, string>> SendersAsync(string user, CancellationToken cancellationToken = default);
}

/// <summary>
/// Where a server keeps save backups and the uploads under way. It keeps bytes and documents: the server does the
/// protocol's work (the fields, the digests, the limits, the pruning beyond <see cref="SaveLimits.Kept"/>, the zip or the
/// encrypted header), one request at a time, so a store need not be safe against itself. <see cref="MemorySaves"/> holds
/// them in memory. What a store throws makes the server answer 500.
/// </summary>
public interface ISaveStore
{
    /// <summary>The account's backups, the oldest kept first.</summary>
    ValueTask<IReadOnlyList<Save>> SavesAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>A backup's bytes, as kept; <c>null</c> when the account has none of that id.</summary>
    ValueTask<LibraryFile?> ArchiveAsync(string user, string saveId, CancellationToken cancellationToken = default);

    /// <summary>Keeps a new backup sent in one request.</summary>
    ValueTask KeepAsync(string user, Save save, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>Removes a backup; <c>false</c> when the account has none of that id.</summary>
    ValueTask<bool> DropSaveAsync(string user, string saveId, CancellationToken cancellationToken = default);

    /// <summary>Opens an upload.</summary>
    ValueTask OpenUploadAsync(UploadSession session, CancellationToken cancellationToken = default);

    /// <summary>An upload under way, with the bytes held now as its <c>Offset</c>; <c>null</c> when unknown.</summary>
    ValueTask<UploadSession?> UploadAsync(string id, CancellationToken cancellationToken = default);

    /// <summary>Every upload under way.</summary>
    ValueTask<IReadOnlyList<UploadSession>> UploadsAsync(CancellationToken cancellationToken = default);

    /// <summary>Adds a chunk at the end of the upload and gives its new offset.</summary>
    ValueTask<long> AppendAsync(string id, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>The SHA-256 of the bytes received, in lower-case hex, and their first 16 bytes.</summary>
    ValueTask<(string Sha256, byte[] Head)> UploadDigestAsync(string id, CancellationToken cancellationToken = default);

    /// <summary>Makes the upload's bytes the backup <paramref name="save"/>; the upload is gone.</summary>
    ValueTask KeepUploadAsync(string id, Save save, CancellationToken cancellationToken = default);

    /// <summary>Drops an upload and its bytes.</summary>
    ValueTask AbandonAsync(string id, CancellationToken cancellationToken = default);

    /// <summary>Erases an account's backups and uploads (SPEC.md § 5.7).</summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);
}

/// <summary>Save backups served: where they are kept, the limits and whether encrypted ones are taken. Give it to <see cref="ServerOptions.Saves"/>.</summary>
/// <param name="Store">Where the backups are kept.</param>
public sealed record SaveOptions(ISaveStore Store)
{
    /// <summary>The limits.</summary>
    public SaveLimits Limits { get; init; } = new();

    /// <summary>
    /// Whether the server keeps encrypted backups as they come (the family <c>encrypted_saves</c>, SPEC.md § 9.4);
    /// otherwise it answers 400 to one (L-9.4-5).
    /// </summary>
    public bool Encrypted { get; init; } = true;

    /// <summary>
    /// Whether the server takes new saves (SPEC.md § 9.1); <see cref="LanternServer.SavesNew"/> changes it while the server
    /// runs. <c>false</c> keeps those there are, listed, given and erased, and the handshake says <c>limits.saves_new</c>.
    /// </summary>
    public bool TakesNew { get; init; } = true;
}

/// <summary>An <see cref="ISaveStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemorySaves : ISaveLineageStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, List<(Save Save, byte[] Data)>> _saves = new(StringComparer.Ordinal);
    private readonly Dictionary<string, (UploadSession Session, MemoryStream Data)> _uploads = new(StringComparer.Ordinal);
    private readonly Dictionary<(string User, string SaveId), string> _senders = [];

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<Save>> SavesAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<Save>>(
                _saves.TryGetValue(user, out var held) ? [.. held.Select(h => h.Save)] : []);
        }
    }

    /// <inheritdoc />
    public ValueTask<LibraryFile?> ArchiveAsync(string user, string saveId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            if (_saves.TryGetValue(user, out var held) && held.Find(h => h.Save.SaveId == saveId) is { Save: not null } found)
            {
                return ValueTask.FromResult<LibraryFile?>(LibraryFile.FromBytes(
                    found.Data, found.Save.Encryption is not null ? "application/octet-stream" : "application/zip"));
            }

            return ValueTask.FromResult<LibraryFile?>(null);
        }
    }

    /// <inheritdoc />
    public ValueTask KeepAsync(string user, Save save, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            Held(user).Add((Bare(save), data.ToArray()));
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public async ValueTask KeepSentAsync(string user, Save save, string? deviceId, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(save);
        await KeepAsync(user, save, data, cancellationToken).ConfigureAwait(false);
        Sent(user, save.SaveId, deviceId);
    }

    /// <inheritdoc />
    public async ValueTask KeepSentUploadAsync(string id, Save save, string? deviceId, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(save);
        string user;
        lock (_lock)
        {
            user = Upload(id).Session.User;
        }

        await KeepUploadAsync(id, save, cancellationToken).ConfigureAwait(false);
        Sent(user, save.SaveId, deviceId);
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, string>> SendersAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyDictionary<string, string>>(
                _senders.Where(s => s.Key.User == user).ToDictionary(s => s.Key.SaveId, s => s.Value, StringComparer.Ordinal));
        }
    }

    private void Sent(string user, string saveId, string? deviceId)
    {
        if (deviceId is not null)
        {
            lock (_lock)
            {
                _senders[(user, saveId)] = deviceId;
            }
        }
    }

    /// <inheritdoc />
    public ValueTask<bool> DropSaveAsync(string user, string saveId, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _senders.Remove((user, saveId));
            return ValueTask.FromResult(_saves.TryGetValue(user, out var held) && held.RemoveAll(h => h.Save.SaveId == saveId) > 0);
        }
    }

    /// <inheritdoc />
    public ValueTask OpenUploadAsync(UploadSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        lock (_lock)
        {
            _uploads[session.Id] = (session with { Offset = 0 }, new MemoryStream());
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<UploadSession?> UploadAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_uploads.TryGetValue(id, out var held) ? held.Session with { Offset = held.Data.Length } : null);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<UploadSession>> UploadsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<UploadSession>>([.. _uploads.Values.Select(h => h.Session with { Offset = h.Data.Length })]);
        }
    }

    /// <inheritdoc />
    public ValueTask<long> AppendAsync(string id, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var held = Upload(id);
            held.Data.Write(data.Span);
            return ValueTask.FromResult(held.Data.Length);
        }
    }

    /// <inheritdoc />
    public ValueTask<(string Sha256, byte[] Head)> UploadDigestAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var bytes = Upload(id).Data.ToArray();
            return ValueTask.FromResult((Digests.Sha256Hex(bytes), bytes[..Math.Min(bytes.Length, 16)]));
        }
    }

    /// <inheritdoc />
    public ValueTask KeepUploadAsync(string id, Save save, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            var held = Upload(id);
            _uploads.Remove(id);
            Held(held.Session.User).Add((Bare(save), held.Data.ToArray()));
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask AbandonAsync(string id, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _uploads.Remove(id);
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _saves.Remove(user);
            foreach (var key in _senders.Keys.Where(k => k.User == user).ToList())
            {
                _senders.Remove(key);
            }

            foreach (var id in _uploads.Where(u => u.Value.Session.User == user).Select(u => u.Key).ToList())
            {
                _uploads.Remove(id);
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <summary>A backup as the store keeps it: its document without the <c>schema</c> a reply adds.</summary>
    private static Save Bare(Save save) => Save.FromJson(Docs.Bare(save.ToJson()));

    private List<(Save Save, byte[] Data)> Held(string user)
    {
        if (!_saves.TryGetValue(user, out var held))
        {
            _saves[user] = held = [];
        }

        return held;
    }

    private (UploadSession Session, MemoryStream Data) Upload(string id) =>
        _uploads.TryGetValue(id, out var held) ? held : throw new InvalidOperationException("no such upload");
}
