// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// Something a device of an account did (SPEC.md § 5.8), as kept: no address, key or token (L-5.8-4), a device's name
/// and id, and the title.
/// </summary>
/// <param name="Id">Its id (<c>a_…</c>).</param>
/// <param name="User">The account it is of.</param>
/// <param name="Kind"><c>download</c>, <c>save</c>, <c>request</c>, <c>signed_in</c> or <c>signed_out</c>.</param>
/// <param name="Time">When, Unix seconds.</param>
/// <param name="Device">The device's name.</param>
/// <param name="DeviceId">The device's id, which clients are not given.</param>
public sealed record StoredActivity(string Id, string User, string Kind, long Time, string Device, string DeviceId)
{
    /// <summary>The platform of the title or the homebrew.</summary>
    public string? Platform { get; init; }

    /// <summary>The title, when it is about one.</summary>
    public string? TitleId { get; init; }

    /// <summary>The homebrew, when it is about one.</summary>
    public string? Homebrew { get; init; }

    /// <summary>The name of the title or the homebrew.</summary>
    public string? Name { get; init; }

    /// <summary>Its order, which the store gives.</summary>
    public long Seq { get; init; }

    /// <summary>Whether both are a download of the same thing by the same device.</summary>
    public bool SameDownload(StoredActivity other)
    {
        ArgumentNullException.ThrowIfNull(other);
        return Kind == "download" && other.Kind == Kind && other.User == User && other.DeviceId == DeviceId
            && other.Platform == Platform && other.TitleId == TitleId && other.Homebrew == Homebrew;
    }

    /// <summary>What its account reads.</summary>
    internal ActivityItem Document() => new()
    {
        Id = Id,
        Kind = Kind,
        Time = ServerTime.FormatRfc3339(Time),
        Device = Device,
        Platform = Platform,
        TitleId = TitleId,
        Homebrew = Homebrew,
        Name = Name,
    };
}

/// <summary>
/// What the server keeps of the accounts' activity (SPEC.md § 5.8); <see cref="MemoryActivity"/> keeps it in memory.
/// The server notes what happens, erases what is older than <see cref="ServerOptions.ActivityDays"/> (L-5.8-12) and
/// forgets an account that is deleted. Calls may come together.
/// </summary>
public interface IActivityStore
{
    /// <summary>
    /// Keeps an item as its account's newest; <c>false</c>, and nothing kept, for a download already kept after
    /// <paramref name="since"/> (<see cref="StoredActivity.SameDownload"/>, L-5.8-11). Beyond
    /// <see cref="MemoryActivity.Limit"/> items, the account's oldest go.
    /// </summary>
    ValueTask<bool> AddAsync(StoredActivity item, long since, CancellationToken cancellationToken = default);

    /// <summary>An account's items of after <paramref name="since"/>, the newest first.</summary>
    ValueTask<IReadOnlyList<StoredActivity>> ActivityAsync(string user, long since, CancellationToken cancellationToken = default);

    /// <summary>Erases every account's items of <paramref name="until"/> or before.</summary>
    ValueTask PurgeAsync(long until, CancellationToken cancellationToken = default);

    /// <summary>Erases an account's items.</summary>
    ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default);
}

/// <summary>An <see cref="IActivityStore"/> in memory, for tests, demos and small servers.</summary>
public sealed class MemoryActivity : IActivityStore
{
    /// <summary>The items kept per account, the oldest erased beyond.</summary>
    public const int Limit = 1000;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, List<StoredActivity>> _items = new(StringComparer.Ordinal); // the oldest first
    private long _seq;

    /// <inheritdoc />
    public ValueTask<bool> AddAsync(StoredActivity item, long since, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(item);
        lock (_lock)
        {
            if (!_items.TryGetValue(item.User, out var mine))
            {
                _items[item.User] = mine = [];
            }

            if (mine.Exists(i => i.Time > since && i.SameDownload(item)))
            {
                return ValueTask.FromResult(false);
            }

            mine.Add(item with { Seq = ++_seq });
            if (mine.Count > Limit)
            {
                mine.RemoveRange(0, mine.Count - Limit);
            }

            return ValueTask.FromResult(true);
        }
    }

    /// <inheritdoc />
    public ValueTask<IReadOnlyList<StoredActivity>> ActivityAsync(string user, long since, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            return ValueTask.FromResult<IReadOnlyList<StoredActivity>>(
                [.. (_items.GetValueOrDefault(user) ?? []).Where(i => i.Time > since).Reverse()]);
        }
    }

    /// <inheritdoc />
    public ValueTask PurgeAsync(long until, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            foreach (var (user, items) in _items.ToList())
            {
                items.RemoveAll(i => i.Time <= until);
                if (items.Count == 0)
                {
                    _items.Remove(user);
                }
            }
        }

        return ValueTask.CompletedTask;
    }

    /// <inheritdoc />
    public ValueTask ForgetAsync(string user, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            _items.Remove(user);
        }

        return ValueTask.CompletedTask;
    }
}
