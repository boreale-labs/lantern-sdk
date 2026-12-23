// SPDX-License-Identifier: MIT

using System.Security.Cryptography;

namespace Lantern.Server;

/// <summary>A change of a library, as an <see cref="IChangeLog"/> keeps it.</summary>
/// <param name="Kind"><c>added</c> or <c>removed</c> (an app), or <c>title</c> (a title's sheet, added, changed or removed).</param>
/// <param name="Key">The app's id, or <c>platform/title_id</c>.</param>
/// <param name="Platform">The platform's name.</param>
public sealed record LoggedChange(string Kind, string Key, string Platform);

/// <summary>
/// Where a library records its changes, for its <see cref="IJournal"/>: <see cref="MemoryJournal"/>, or the
/// <c>SqliteJournal</c> of <c>Lantern.Server.Sqlite</c>, which survives a restart. Its members are called from any thread, and
/// answer at once.
/// </summary>
public interface IChangeLog
{
    /// <summary>Names this log: a token of another one is too old (410).</summary>
    string Epoch { get; }

    /// <summary>The position of the last change, 0 before the first.</summary>
    int Position { get; }

    /// <summary>The oldest position it still answers from: that of the last change dropped, 0 before one is.</summary>
    int Oldest { get; }

    /// <summary>Records a change, at the next position: its kind, its key and its platform, as <see cref="LoggedChange"/> has them.</summary>
    void Record(string kind, string key, string platform);

    /// <summary>The changes after the position <paramref name="after"/>, in order, of <paramref name="platform"/> or of every one.</summary>
    IReadOnlyList<LoggedChange> Since(int after, string? platform);
}

/// <summary>An <see cref="IChangeLog"/> in memory: a restart begins another, and every token given before is too old.</summary>
public sealed class MemoryJournal : IChangeLog
{
    /// <summary>How many changes are kept unless told otherwise.</summary>
    public const int DefaultKeep = 10000;

    private readonly Lock _lock = new();
    private readonly List<LoggedChange> _changes = [];
    private readonly int _keep;
    private int _floor;

    /// <summary>An empty log, of the last <paramref name="keep"/> changes; <paramref name="entropy"/> draws its epoch.</summary>
    public MemoryJournal(int keep = DefaultKeep, Action<Span<byte>>? entropy = null)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(keep, 1);
        _keep = keep;
        var raw = new byte[4];
        (entropy ?? RandomNumberGenerator.Fill)(raw);
        Epoch = Signatures.ToBase64Url(raw);
    }

    /// <inheritdoc />
    public string Epoch { get; }

    /// <inheritdoc />
    public int Position
    {
        get
        {
            lock (_lock)
            {
                return _floor + _changes.Count;
            }
        }
    }

    /// <inheritdoc />
    public int Oldest
    {
        get
        {
            lock (_lock)
            {
                return _floor;
            }
        }
    }

    /// <inheritdoc />
    public void Record(string kind, string key, string platform)
    {
        lock (_lock)
        {
            _changes.Add(new LoggedChange(kind, key, platform));
            if (_changes.Count > _keep)
            {
                _changes.RemoveAt(0);
                _floor++;
            }
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<LoggedChange> Since(int after, string? platform)
    {
        lock (_lock)
        {
            return [.. _changes.Skip(after - _floor).Where(c => platform is null || c.Platform == platform)];
        }
    }
}
