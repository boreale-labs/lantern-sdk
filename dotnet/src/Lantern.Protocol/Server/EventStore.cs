// SPDX-License-Identifier: MIT

using System.Security.Cryptography;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>An event as it is kept.</summary>
/// <param name="Seq">Its place, from 1.</param>
/// <param name="Id">Its id, as a client is given it: a sealed token, which also says where the library's journal was.</param>
/// <param name="Event">Its type.</param>
/// <param name="Data">Its data, with the <c>schema</c>; not to be changed.</param>
public sealed record StoredEvent(int Seq, string Id, string Event, JsonObject Data)
{
    /// <summary>Who may see it: the scope is there, its type's when the event did not say.</summary>
    public EventAudience Audience { get; init; } = new();

    /// <summary>What changed in the library, for the event <c>library</c>.</summary>
    public IReadOnlyList<LibraryChange> Changes { get; init; } = [];

    /// <summary>
    /// What is left of it once the account <paramref name="user"/> is deleted: nothing of one that is about it, and an event
    /// <c>message</c> about others without the account's own counts; itself when it says nothing of the account.
    /// </summary>
    public StoredEvent? Without(string user)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (Audience.User == user)
        {
            return null;
        }

        string[] counts = Event == "message" ? [.. MessageCounts.Where(c => (Data[c] as JsonObject)?.ContainsKey(user) == true)] : [];
        if (counts.Length == 0)
        {
            return this;
        }

        var data = Data.DeepClone().AsObject(); // the one that is kept may be under a reader's eyes
        foreach (var count in counts)
        {
            data[count]!.AsObject().Remove(user);
        }

        return this with { Data = data };
    }

    /// <summary>The parts of an event <c>message</c> that hold a count for each account, by its name.</summary>
    private static readonly string[] MessageCounts = ["unread", "unread_quiet"];
}

/// <summary>
/// Where a server keeps its events (<see cref="EventOptions.Store"/>): <see cref="MemoryEvents"/>, or the <c>SqliteEvents</c> of
/// <c>Lantern.Server.Sqlite</c>, which survives a restart. Its members are called from any thread, and answer at once: an event is
/// written while the server does what it tells of.
/// </summary>
public interface IEventStore
{
    /// <summary>Names this journal: an id of another one is too old (410).</summary>
    string Epoch { get; }

    /// <summary>The place of the last event, 0 before the first.</summary>
    int Seq { get; }

    /// <summary>The place of the last event dropped, 0 before one is: an id older than it is gone. It never goes back.</summary>
    int Floor { get; }

    /// <summary>How often to look for the events that other processes write here, above zero; <c>null</c> when none does.</summary>
    TimeSpan? Poll { get; }

    /// <summary>
    /// Keeps the event that <paramref name="make"/> gives for its place, the one after <see cref="Seq"/>, and of all of them the
    /// last <paramref name="keep"/> alone. Two events never get the same place.
    /// </summary>
    StoredEvent Add(Func<int, StoredEvent> make, int keep);

    /// <summary>The events after the place <paramref name="seq"/>, in order.</summary>
    IReadOnlyList<StoredEvent> After(int seq);

    /// <summary>
    /// The account <paramref name="user"/> is deleted: of each event kept, only what <see cref="StoredEvent.Without"/> leaves stays,
    /// in its place. <see cref="Epoch"/>, <see cref="Seq"/> and <see cref="Floor"/> do not move.
    /// </summary>
    void Forget(string user);
}

/// <summary>An <see cref="IEventStore"/> in memory: a restart begins another, and every id given before is too old.</summary>
public sealed class MemoryEvents : IEventStore
{
    private readonly Lock _lock = new();
    private readonly List<StoredEvent> _events = [];
    private int _seq;
    private int _floor;

    /// <summary>No event yet; <paramref name="entropy"/> draws the epoch.</summary>
    public MemoryEvents(Action<Span<byte>>? entropy = null)
    {
        var raw = new byte[6];
        (entropy ?? RandomNumberGenerator.Fill)(raw);
        Epoch = Signatures.ToBase64Url(raw);
    }

    /// <inheritdoc />
    public string Epoch { get; }

    /// <inheritdoc />
    public int Seq
    {
        get
        {
            lock (_lock)
            {
                return _seq;
            }
        }
    }

    /// <inheritdoc />
    public int Floor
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
    public TimeSpan? Poll => null;

    /// <inheritdoc />
    public StoredEvent Add(Func<int, StoredEvent> make, int keep)
    {
        ArgumentNullException.ThrowIfNull(make);
        ArgumentOutOfRangeException.ThrowIfLessThan(keep, 1);
        lock (_lock)
        {
            var made = make(_seq + 1);
            _seq++;
            _events.Add(made);
            _floor = Math.Max(_floor, _seq - keep);
            _events.RemoveRange(0, _events.TakeWhile(e => e.Seq <= _floor).Count());

            return made;
        }
    }

    /// <inheritdoc />
    public IReadOnlyList<StoredEvent> After(int seq)
    {
        lock (_lock)
        {
            return [.. _events.Where(e => e.Seq > seq)];
        }
    }

    /// <inheritdoc />
    public void Forget(string user)
    {
        lock (_lock)
        {
            var left = _events.Select(e => e.Without(user)).OfType<StoredEvent>().ToList();
            _events.Clear();
            _events.AddRange(left);
        }
    }
}
