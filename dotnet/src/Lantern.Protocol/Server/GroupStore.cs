// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>One account's devices together (SPEC.md § 28), for <see cref="ServerOptions.Groups"/>.</summary>
/// <param name="Store">Where what the devices leave is kept.</param>
public sealed record GroupOptions(IGroupStore Store)
{
    /// <summary>The owner's switch at first; off, what was left is erased. <see cref="LanternServer.SetGroupsOnAsync"/> changes it while the server runs.</summary>
    public bool On { get; init; } = true;

    /// <summary>Whether a device that keeps nothing yet may take part (L-28-5). <see cref="LanternServer.GroupsNew"/> changes it while the server runs.</summary>
    public bool TakesNew { get; init; } = true;
}

/// <summary>A sealed document of a group as it was sent.</summary>
/// <param name="User">The account.</param>
/// <param name="Homebrew">The group's homebrew.</param>
/// <param name="Device">The device's id.</param>
/// <param name="Name">The document's name.</param>
/// <param name="Seq">Its turn.</param>
/// <param name="Sealed">Its sealed bytes, in base64 as sent.</param>
public sealed record StoredGroupDocument(string User, string Homebrew, string Device, string Name, long Seq, string Sealed)
{
    /// <summary>The store's count when it was kept: what an answer's <c>since</c> is compared with.</summary>
    public long Change { get; init; }
}

/// <summary>
/// What a server keeps of its accounts' groups (SPEC.md § 28): for each account, homebrew, device and name, the last sealed
/// document taken. A store reads none: it has no key. The server calls it in turn, never twice at once.
/// </summary>
public interface IGroupStore
{
    /// <summary>What an account's devices keep, every homebrew.</summary>
    ValueTask<IReadOnlyList<StoredGroupDocument>> DocumentsAsync(string user, CancellationToken cancellationToken = default);

    /// <summary>Keeps each in place of the one of its account, homebrew, device and name, with the next <c>change</c>, set here.</summary>
    ValueTask KeepAsync(IReadOnlyList<StoredGroupDocument> documents, CancellationToken cancellationToken = default);

    /// <summary>The <c>change</c> of the last document kept, never one given before; 0 at first.</summary>
    ValueTask<long> ChangeAsync(CancellationToken cancellationToken = default);

    /// <summary>Notes when a device last passed, to the minute.</summary>
    ValueTask SawAsync(string device, string at, CancellationToken cancellationToken = default);

    /// <summary>When a device last passed, or <c>null</c>.</summary>
    ValueTask<string?> SeenAsync(string device, CancellationToken cancellationToken = default);

    /// <summary>The accounts whose devices keep something.</summary>
    ValueTask<IReadOnlyList<string>> UsersAsync(CancellationToken cancellationToken = default);

    /// <summary>Erases an account's documents, of one homebrew or all, of one device or all.</summary>
    ValueTask EraseAsync(string user, string? homebrew = null, string? device = null, CancellationToken cancellationToken = default);

    /// <summary>Erases everything: its owner turned the family off (L-28-12).</summary>
    ValueTask ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>Groups held in memory: gone with the process, which has its devices send again (L-28-40).</summary>
public sealed class MemoryGroups : IGroupStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<(string User, string Homebrew, string Device, string Name), StoredGroupDocument> _documents = [];
    private readonly Dictionary<string, string> _seen = new(StringComparer.Ordinal);
    // From the clock: a `since` from before a restart stays behind what is kept after it.
    private long _change = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredGroupDocument>> DocumentsAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredGroupDocument>>([.. _documents.Values.Where(d => d.User == user)]);
        }
    }

    /// <inheritdoc />
    public ValueTask KeepAsync(IReadOnlyList<StoredGroupDocument> documents, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(documents);
        lock (_lock)
        {
            foreach (var d in documents)
            {
                _documents[(d.User, d.Homebrew, d.Device, d.Name)] = d with { Change = ++_change };
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<long> ChangeAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_change);
        }
    }

    /// <inheritdoc />
    public ValueTask SawAsync(string device, string at, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _seen[device] = at;
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask<string?> SeenAsync(string device, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult(_seen.GetValueOrDefault(device));
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<string>> UsersAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<string>>([.. _documents.Values.Select(d => d.User).Distinct(StringComparer.Ordinal)]);
        }
    }

    /// <inheritdoc />
    public ValueTask EraseAsync(string user, string? homebrew = null, string? device = null, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var (key, _) in _documents.Where(e => e.Key.User == user && (homebrew is null || e.Key.Homebrew == homebrew) && (device is null || e.Key.Device == device)).ToList())
            {
                _documents.Remove(key);
            }

            var still = _documents.Keys.Select(k => k.Device).ToHashSet(StringComparer.Ordinal);
            foreach (var gone in _seen.Keys.Where(d => !still.Contains(d)).ToList())
            {
                _seen.Remove(gone);
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ClearAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _documents.Clear();
            _seen.Clear();
        }

        return ValueTask.CompletedTask;
    }
}
