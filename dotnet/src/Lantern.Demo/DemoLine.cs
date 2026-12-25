// SPDX-License-Identifier: MIT

using Lantern.Server;

namespace Lantern.Demo;

/// <summary>
/// A line for files in memory: what an application writes behind <see cref="ServerOptions.Queue"/>, after the reference
/// server's (<c>spec/server/line.py</c>). It has <paramref name="slots"/> turns, and its accounts <paramref name="passes"/> each.
/// </summary>
public sealed class DemoLine(int slots, int passes = 0, Func<DateTimeOffset>? now = null) : IFileLine
{
    private const int Hold = 60; // how long a turn waits for its device
    private const string Somebody = "somebody";

    private static readonly TimeSpan Lasts = TimeSpan.FromMinutes(20); // a turn, when others wait
    private static readonly TimeSpan Idle = TimeSpan.FromSeconds(15); // a turn nobody uses
    private static readonly TimeSpan Keep = TimeSpan.FromMinutes(15); // a place whose device is silent

    private readonly Lock _gate = new();
    private readonly Func<DateTimeOffset> _now = now ?? (() => DateTimeOffset.UtcNow);
    private readonly Dictionary<string, Waiter> _places = [];
    private readonly Dictionary<string, Slot> _turns = [];
    private readonly Dictionary<string, int> _spent = [];
    private readonly Queue<(string Key, LineFile File)> _asked = [];
    private int _count;

    /// <summary>Tells a turn: <see cref="LanternServer.TurnCame"/> once the server is made.</summary>
    public Action<string, int>? Tell { get; set; }

    /// <summary>What the devices asked last.</summary>
    public IReadOnlyList<(string Key, LineFile File)> Asked
    {
        get
        {
            lock (_gate)
            {
                return [.. _asked];
            }
        }
    }

    /// <summary>How many devices have a place.</summary>
    public int Places
    {
        get
        {
            lock (_gate)
            {
                return _places.Count;
            }
        }
    }

    /// <summary>Somebody else takes a turn.</summary>
    public void Take()
    {
        lock (_gate)
        {
            _turns[Somebody] = new Slot(_now(), Open: true);
        }
    }

    /// <summary>They give it back.</summary>
    public void Free()
    {
        lock (_gate)
        {
            _turns.Remove(Somebody);
            Settle(null);
        }
    }

    public Task<QueuePlace?> PlaceAsync(LineCaller caller, LineFile file, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            var now = _now();
            _asked.Enqueue((caller.Key, file));
            if (_asked.Count > 1000)
            {
                _asked.Dequeue();
            }

            if (!_turns.ContainsKey(caller.Key))
            {
                if (!_places.TryGetValue(caller.Key, out var place))
                {
                    _places[caller.Key] = place = new Waiter(caller.Account ?? string.Empty, ++_count);
                }

                place.Heard = now;
            }

            Settle(caller.Key);
            if (Has(caller.Key))
            {
                _places.Remove(caller.Key);
                _turns[caller.Key] = new Slot(now, Open: false); // a real one waits for the answer's end
            }

            if (_turns.TryGetValue(caller.Key, out var turn))
            {
                turn.Used = now;
                return Task.FromResult<QueuePlace?>(null);
            }

            return Task.FromResult<QueuePlace?>(Said(caller));
        }
    }

    public Task<QueuePlace> LookAsync(LineCaller caller, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (_places.TryGetValue(caller.Key, out var place))
            {
                place.Heard = _now();
            }

            Settle(caller.Key);
            return Task.FromResult(Said(caller));
        }
    }

    public Task LeaveAsync(LineCaller caller, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            _places.Remove(caller.Key);
            _turns.Remove(caller.Key);
            Settle(null);
            return Task.CompletedTask;
        }
    }

    public Task<QueuePlace?> UsePassAsync(LineCaller caller, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            if (Has(caller.Key) || !_places.TryGetValue(caller.Key, out var place))
            {
                return Task.FromResult<QueuePlace?>(null);
            }

            if (!place.Priority)
            {
                var spent = _spent.GetValueOrDefault(place.Account);
                if (spent >= passes)
                {
                    return Task.FromResult<QueuePlace?>(null);
                }

                (_spent[place.Account], place.Priority) = (spent + 1, true);
            }

            Settle(caller.Key);
            return Task.FromResult<QueuePlace?>(Said(caller));
        }
    }

    /// <summary>Whether a turn waits for a device.</summary>
    private bool Has(string key) => _places.TryGetValue(key, out var place) && place.Held >= _now();

    /// <summary>Those that wait, the first to be served first.</summary>
    private List<string> Order() =>
        [.. _places.Where(p => !Has(p.Key)).OrderBy(p => !p.Value.Priority).ThenBy(p => p.Value.Number).Select(p => p.Key)];

    private bool Room() => _turns.Count + _places.Keys.Count(Has) < slots;

    /// <summary>Ends the turns and the places that are over, and gives what is free to the next ones; <paramref name="asking"/> is not told.</summary>
    private void Settle(string? asking)
    {
        var now = _now();
        var others = _places.Count > 0;
        foreach (var (key, turn) in _turns.ToList())
        {
            if ((!turn.Open && now - turn.Used > Idle) || (others && now - turn.Began > Lasts))
            {
                _turns.Remove(key);
            }
        }

        foreach (var (key, place) in _places.ToList())
        {
            if (now - place.Heard > Keep)
            {
                _places.Remove(key);
            }
        }

        foreach (var key in Order())
        {
            if (!Room())
            {
                break;
            }

            _places[key].Held = now.AddSeconds(Hold);
            if (key != asking)
            {
                Tell?.Invoke(key, Hold);
            }
        }
    }

    private QueuePlace Said(LineCaller caller)
    {
        long? left = passes > 0 && caller.Account is { } account ? passes - _spent.GetValueOrDefault(account) : null;
        if (_turns.ContainsKey(caller.Key) || Has(caller.Key))
        {
            return new QueuePlace { State = QueueRules.Turn, Passes = left };
        }

        var waiting = Order();
        if (_places.TryGetValue(caller.Key, out var place))
        {
            return new QueuePlace
            {
                State = QueueRules.Waiting,
                Position = waiting.IndexOf(caller.Key) + 1,
                Retry = 10,
                Keep = (long)Keep.TotalSeconds,
                Priority = place.Priority,
                Passes = left,
            };
        }

        return Room()
            ? new QueuePlace { State = QueueRules.Free, Passes = left }
            : new QueuePlace { State = QueueRules.Full, Position = waiting.Count + 1, Passes = left };
    }

    private sealed class Waiter(string account, int number)
    {
        public string Account { get; } = account;

        public int Number { get; } = number; // the order of arrival

        public DateTimeOffset Heard { get; set; }

        public bool Priority { get; set; }

        public DateTimeOffset? Held { get; set; } // until when a turn waits for it
    }

    private sealed record Slot(DateTimeOffset Began, bool Open)
    {
        public DateTimeOffset Used { get; set; } = Began;
    }
}
