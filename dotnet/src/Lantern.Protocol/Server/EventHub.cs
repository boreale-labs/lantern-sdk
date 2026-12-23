// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The limits of the events a server offers (<see cref="ServerOptions.Events"/>); the defaults are those of SPEC.md
/// § 18.4.
/// </summary>
public sealed record EventOptions
{
    /// <summary>The seconds between two lines on a stream at most (<c>limits.heartbeat</c>, 5 to 60; 15 by default).</summary>
    public int Heartbeat { get; init; } = 15;

    /// <summary>How many streams a token holds at once (<c>limits.event_streams</c>, 1 or more; 2 by default); an anonymous caller, an address.</summary>
    public int Streams { get; init; } = 2;

    /// <summary>The longest wait of a long poll, in seconds (<c>limits.wait</c>, 30 to 300; 60 by default).</summary>
    public int Wait { get; init; } = 60;

    /// <summary>How many events are kept: an id older than the last <see cref="Keep"/> is gone, 410 (10000 by default).</summary>
    public int Keep { get; init; } = 10000;

    /// <summary>How long a stream stays open before the server ends it, in seconds (an hour by default); a client then connects again with the last id it read.</summary>
    public int Lifetime { get; init; } = 3600;

    /// <summary>The seconds a client waits before it connects again, which the stream says (<c>retry</c>, in milliseconds there) and <c>shutdown</c> too (5 by default, 1 to 3600).</summary>
    public int Retry { get; init; } = 5;

    /// <summary>
    /// Where the events are kept: in memory by default (<see cref="MemoryEvents"/>), where a restart makes every id too old. With one
    /// that survives it, give <see cref="ServerOptions.Secret"/> too, the same each time: it seals the ids.
    /// </summary>
    public IEventStore? Store { get; init; }

    /// <summary>What is wrong with the limits, as (name, rule), or <c>null</c>.</summary>
    internal (string Name, string Rule)? Problem =>
        Heartbeat is < 5 or > 60 ? ("events.heartbeat", "5 to 60 seconds (SPEC.md § 18.4)")
        : Streams < 1 ? ("events.streams", "1 or more (SPEC.md § 18.4)")
        : Wait is < 30 or > 300 ? ("events.wait", "30 to 300 seconds (SPEC.md § 18.4)")
        : Keep < 1 ? ("events.keep", "1 or more")
        : Lifetime < 1 ? ("events.lifetime", "1 second or more")
        : Retry is < 1 or > 3600 ? ("events.retry", "1 to 3600 seconds")
        : null;
}

/// <summary>Who may see an event, beside the scope its type asks for.</summary>
public sealed record EventAudience
{
    /// <summary>The scope a caller needs, when not its type's (an event of the application's own).</summary>
    public string? Scope { get; init; }

    /// <summary>The account it is for (a request's, a backup's, sync's).</summary>
    public string? User { get; init; }

    /// <summary>The platform it is of, when it is of one.</summary>
    public string? Platform { get; init; }

    /// <summary>A title it is of: hidden from a caller whose rating cap hides it (SPEC.md § 5.6).</summary>
    public string? TitleId { get; init; }
}

/// <summary>The events of a server, and what streams and long polls wait on.</summary>
internal sealed class EventHub(IEventStore store, int keep)
{
    private readonly Lock _sync = new();
    private readonly List<TaskCompletionSource> _waiters = [];
    private Timer? _watch;
    private bool _watching;
    private int _seen = -1;
    private int? _retry;

    /// <summary>Changes with the journal: an id of another epoch is too old (410).</summary>
    public string Epoch => store.Epoch;

    /// <summary>The place of the last event.</summary>
    public int Seq => store.Seq;

    /// <summary>The oldest event an id may resume after.</summary>
    public int Floor => store.Floor;

    /// <summary>The seconds a client waits before it connects again, once the server is stopping; <c>null</c> until then.</summary>
    public int? Stopping
    {
        get
        {
            lock (_sync)
            {
                return _retry;
            }
        }
    }

    /// <summary>Records an event, whose id <paramref name="idOf"/> gives for its place.</summary>
    public void Emit(string name, JsonObject data, Func<int, string> idOf, EventAudience audience, IReadOnlyList<LibraryChange>? changes = null)
    {
        var document = new JsonObject { ["schema"] = Documents.Schema };
        foreach (var (key, value) in data)
        {
            document[key] = value?.DeepClone();
        }

        store.Add(seq => new StoredEvent(seq, idOf(seq), name, document) { Audience = audience, Changes = changes ?? [] }, keep);
        Wake();
    }

    /// <summary>The events after <paramref name="seq"/>, in order.</summary>
    public IReadOnlyList<StoredEvent> After(int seq) => store.After(seq);

    /// <summary>The account <paramref name="user"/> is deleted: its events go, and its streams and long polls end.</summary>
    public void Forget(string user)
    {
        store.Forget(user);
        Wake();
    }

    /// <summary>Wakes every stream and long poll: an event came, or an account changed.</summary>
    public void Wake()
    {
        List<TaskCompletionSource> waiters;
        lock (_sync)
        {
            waiters = [.. _waiters];
            _waiters.Clear();
        }

        foreach (var waiter in waiters)
        {
            waiter.TrySetResult();
        }
    }

    /// <summary>
    /// Waits for an event after <paramref name="seq"/>, another process's included, or a wake; <paramref name="limit"/> at most, or
    /// until <paramref name="cancellationToken"/> is cancelled.
    /// </summary>
    public async Task WaitAsync(int seq, TimeSpan limit, CancellationToken cancellationToken = default)
    {
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_sync)
        {
            if (_retry is not null)
            {
                return;
            }

            _waiters.Add(done);
            if (store.Poll is { } poll && !_watching)
            {
                _watching = true;
                _watch ??= new Timer(_ => Look(poll));
                _watch.Change(poll, Timeout.InfiniteTimeSpan);
            }
        }

        try
        {
            // Read once it waits: an event that came before that wakes nobody
            if (store.Seq <= seq)
            {
                await done.Task.WaitAsync(limit < TimeSpan.Zero ? TimeSpan.Zero : limit, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (TimeoutException)
        {
            // The limit ran out: the caller looks again
        }
        catch (OperationCanceledException)
        {
            // The stream was dropped: the caller sees its own token
        }
        finally
        {
            lock (_sync)
            {
                _waiters.Remove(done);
            }
        }
    }

    /// <summary>Looks once, for all those that wait, whether another process wrote an event; no more once none waits.</summary>
    private void Look(TimeSpan poll)
    {
        lock (_sync)
        {
            if (_waiters.Count == 0)
            {
                _watching = false;
                return;
            }
        }

        var last = -1;
        try
        {
            last = store.Seq;
        }
#pragma warning disable CA1031 // Those woken read it in their turn, and say what fails
        catch (Exception)
#pragma warning restore CA1031
        {
        }

        if (last < 0 || last != _seen)
        {
            _seen = last;
            Wake();
        }

        _watch!.Change(poll, Timeout.InfiniteTimeSpan);
    }

    /// <summary>The server stops: every stream gets <c>shutdown</c>, then ends (SPEC.md § 18.2, L-18.2-2).</summary>
    public void Shutdown(int retry)
    {
        lock (_sync)
        {
            _retry ??= retry;
        }

        Wake();
    }
}
