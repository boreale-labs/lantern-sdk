// SPDX-License-Identifier: MIT

using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// A maintenance as planned (<see cref="ServerMaintenance.Plan"/>): by default one that starts now, for a day at most, with
/// the events open. <see cref="ServerMaintenance.Planned"/> gives the one to keep, whose <see cref="ToJson"/> gives it back.
/// </summary>
public sealed record PlannedMaintenance
{
    /// <summary>When it begins; now by default.</summary>
    public DateTimeOffset? Start { get; init; }

    /// <summary>When the server expects to be back; <c>null</c> when nobody knows: it then ends <see cref="Longest"/> after its start.</summary>
    public DateTimeOffset? End { get; init; }

    /// <summary>A few words for the server's people, 512 bytes at most in each language.</summary>
    public ServerText? Text { get; init; }

    /// <summary>The families that go on, <c>events</c> by default (<c>peers</c> leaves the grants, and so the mirrors).</summary>
    public IReadOnlyList<string> Open { get; init; } = ["events"];

    /// <summary>How long after the start the files begun before it still go on: 15 minutes by default, zero for not at all.</summary>
    public TimeSpan Grace { get; init; } = TimeSpan.FromMinutes(15);

    /// <summary>
    /// The time over which the consoles come back, one minute (the default) to an hour, in whole seconds: a minute suits a few
    /// consoles, 15 minutes a thousand.
    /// </summary>
    public TimeSpan Spread { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>How long it lasts without an <see cref="End"/>; a day by default.</summary>
    public TimeSpan Longest { get; init; } = TimeSpan.FromDays(1);

    /// <summary>Whether everything goes on for the scope <c>admin</c>, so that the owner looks before the others come back; true by default.</summary>
    public bool Admin { get; init; } = true;

    /// <summary>
    /// Whether the accounts can be read, true by default. When they cannot (they are being restored), a token is answered 503,
    /// never 401, on the handshake too, and nobody is known to be an administrator (L-4.4-5).
    /// </summary>
    public bool Accounts { get; init; } = true;

    /// <summary>When one that was planned ends by itself.</summary>
    internal DateTimeOffset Ends => End ?? Start!.Value + Longest;

    /// <summary>The document to keep, times in RFC 3339 and durations in seconds.</summary>
    public JsonObject ToJson()
    {
        var kept = new JsonObject();
        if (Start is { } start)
        {
            kept["start"] = Kept(start);
        }

        if (End is { } end)
        {
            kept["end"] = Kept(end);
        }

        if (Text is { } text)
        {
            kept["text"] = text.ToJson();
        }

        kept["open"] = new JsonArray([.. Open.Select(f => (JsonNode?)f)]);
        kept["grace"] = Grace.TotalSeconds;
        kept["spread"] = Spread.TotalSeconds;
        kept["longest"] = Longest.TotalSeconds;
        kept["admin"] = Admin;
        kept["accounts"] = Accounts;
        return kept;
    }

    /// <summary>One read again from what <see cref="ToJson"/> gave; what is absent has its default.</summary>
    /// <exception cref="DocumentException">It is not one.</exception>
    public static PlannedMaintenance FromJson(JsonElement data)
    {
        const string Where = "maintenance";
        var defaults = new PlannedMaintenance();
        try
        {
            return new PlannedMaintenance
            {
                Start = Get(data, "start") is { } start ? Moment(start) : null,
                End = Get(data, "end") is { } end ? Moment(end) : null,
                Text = Get(data, "text") is { } text ? ServerText.FromJson(text) : null,
                Open = Get(data, "open") is { } open ? [.. open.EnumerateArray().Select(f => f.GetString() ?? string.Empty)] : defaults.Open,
                Grace = Get(data, "grace") is { } grace ? TimeSpan.FromSeconds(grace.GetDouble()) : defaults.Grace,
                Spread = Get(data, "spread") is { } spread ? TimeSpan.FromSeconds(spread.GetDouble()) : defaults.Spread,
                Longest = Get(data, "longest") is { } longest ? TimeSpan.FromSeconds(longest.GetDouble()) : defaults.Longest,
                Admin = Get(data, "admin")?.GetBoolean() ?? defaults.Admin,
                Accounts = Get(data, "accounts")?.GetBoolean() ?? defaults.Accounts,
            };
        }
        catch (Exception error) when (error is InvalidOperationException or FormatException or OverflowException or ArgumentException)
        {
            throw new DocumentException(Where, "a planned maintenance", error);
        }
    }

    private static string Kept(DateTimeOffset at) => at.UtcDateTime.ToString("O", CultureInfo.InvariantCulture);

    private static DateTimeOffset Moment(JsonElement at) =>
        DateTimeOffset.Parse(at.GetString() ?? string.Empty, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal);

    private static JsonElement? Get(JsonElement data, string name) =>
        data.TryGetProperty(name, out var value) && value.ValueKind != JsonValueKind.Null ? value : null;

    /// <summary>This one as it is kept.</summary>
    /// <exception cref="ArgumentException">SPEC.md § 4.4 does not allow it.</exception>
    internal PlannedMaintenance Checked(DateTimeOffset now)
    {
        var start = (Start ?? now).ToUniversalTime();
        if (End is { } end && end <= start)
        {
            throw new ArgumentException("a maintenance ends after its start");
        }

        // A date has an end too: ten years keep every sum of these within it
        var most = TimeSpan.FromDays(3650);
        if (start.Year > 9000 || Grace < TimeSpan.Zero || Grace > most || Longest <= TimeSpan.Zero || Longest > most
            || Spread < TimeSpan.FromMinutes(1) || Spread > TimeSpan.FromHours(1) || Spread.Ticks % TimeSpan.TicksPerSecond != 0)
        {
            throw new ArgumentException("Grace is zero or more, Longest above it, and Spread a minute to an hour in whole seconds (SPEC.md § 4.4)");
        }

        string[] open = [.. Open.Distinct(StringComparer.Ordinal)];
        if (Array.Find(open, f => !Vocabulary.Families.Contains(f)) is { } unknown)
        {
            throw new ArgumentException(Lantern.Text.Format($"Open names families of the handshake's features, not \"{unknown}\""));
        }

        if (Text is not null && Text.All.Any(t => string.IsNullOrWhiteSpace(t) || Lantern.Text.Printable(t, MaintenanceRules.TextLimit) != t))
        {
            throw new ArgumentException(Lantern.Text.Format(
                $"Text is {MaintenanceRules.TextLimit} bytes at most in each language, not blank, without control characters"));
        }

        return this with { Start = start, End = End?.ToUniversalTime(), Open = open };
    }
}

/// <summary>
/// The maintenance of a server (SPEC.md § 4.4): none, planned, or under way. Every member may be used from any thread.
/// </summary>
/// <example>
/// <code>
/// server.Maintenance.Plan(new() { End = DateTimeOffset.UtcNow.AddHours(1), Text = "The shelf moves to a larger disk." });
/// …
/// server.Maintenance.Stop();
/// </code>
/// </example>
/// <remarks>
/// <see cref="Planned"/> gives what the application keeps, to give it back to <see cref="Plan"/> when it starts again: a
/// restart neither ends a maintenance nor makes it longer (L-4.4-11). Each process of a server has one of its own: plan it
/// in every one, with the same <see cref="PlannedMaintenance.Start"/>.
/// </remarks>
[SuppressMessage("Design", "CA1001:Types that own disposable fields should be disposable", Justification = "The timer lives until the end of the maintenance, or Stop.")]
public sealed class ServerMaintenance
{
    /// <summary>How many readings of files are remembered, to let those begun before a maintenance end.</summary>
    private const int Readings = 20_000;

    /// <summary>The bytes a second of the slowest reader that is still thought to be reading what it was sent.</summary>
    private const long Slowest = 1_000_000;

    /// <summary>How long after the last range was sent a file read in ranges is still being read.</summary>
    private static readonly TimeSpan BetweenRanges = TimeSpan.FromMinutes(10);

    /// <summary>The longest delay of the timer: the clock may be set meanwhile.</summary>
    private static readonly TimeSpan LongestLook = TimeSpan.FromSeconds(30);

    private readonly Func<DateTimeOffset> _clock;
    private readonly Lock _telling = new(); // held while the listeners are told: who follows meanwhile waits until they were
    private readonly Lock _sync = new();
    private readonly List<Action<bool, TimeSpan>> _listeners = [];
    private readonly Dictionary<(string Caller, string File), LinkedListNode<Reading>> _readings = [];
    private readonly LinkedList<Reading> _order = new(); // the oldest first
    private PlannedMaintenance? _planned;
    private int _version; // one more for each change
    private (int Version, State State) _told;
    private TimeSpan _spread = TimeSpan.FromMinutes(1);
    private Timer? _timer;

    /// <summary>None, by <paramref name="clock"/> (the system's by default). A server makes its own without <see cref="ServerOptions.Maintenance"/>.</summary>
    public ServerMaintenance(Func<DateTimeOffset>? clock = null) => _clock = clock ?? (() => DateTimeOffset.UtcNow);

    private enum State
    {
        None,
        Planned,
        Active,
    }

    private sealed class Reading((string Caller, string File) key, DateTimeOffset until)
    {
        public (string Caller, string File) Key { get; } = key;

        public DateTimeOffset Until { get; set; } = until;
    }

    /// <summary>The maintenance planned or under way, to keep; <c>null</c> without one.</summary>
    public PlannedMaintenance? Planned => Current().Planned;

    /// <summary>Whether one is under way.</summary>
    public bool Active => Current().State == State.Active;

    /// <summary>Plans a maintenance, or changes it, and gives it as it is kept.</summary>
    /// <exception cref="ArgumentException">SPEC.md § 4.4 does not allow it; nothing changes.</exception>
    public PlannedMaintenance Plan(PlannedMaintenance maintenance)
    {
        ArgumentNullException.ThrowIfNull(maintenance);
        var planned = maintenance.Checked(_clock());
        Change(planned);
        return planned;
    }

    /// <summary>It is over, or called off.</summary>
    public void Stop() => Change(null);

    /// <summary>
    /// Has <paramref name="told"/> called when a maintenance is planned, changed, begun, ended or called off (L-4.4-13), before
    /// any answer says so, with whether one is under way and the time over which the consoles come back. It must not call
    /// <see cref="Plan"/>, <see cref="Stop"/> nor <see cref="Follow"/>; what it throws neither ends nor keeps a maintenance.
    /// </summary>
    public void Listen(Action<bool, TimeSpan> told)
    {
        ArgumentNullException.ThrowIfNull(told);
        lock (_sync)
        {
            _listeners.Add(told);
        }

        Watch();
    }

    /// <summary>
    /// Tells the listeners what began, ended or changed since they were last told. The server does it at each request, and a
    /// timer at the time planned.
    /// </summary>
    public void Follow()
    {
        lock (_telling)
        {
            Action<bool, TimeSpan>[] listeners;
            State state;
            TimeSpan spread;
            lock (_sync)
            {
                (_planned, state) = At(_clock());
                var now = state == State.None ? default : (_version, state); // over and called off are the same
                if (now == _told)
                {
                    return;
                }

                _told = now;
                spread = _spread;
                listeners = [.. _listeners];
            }

            foreach (var told in listeners)
            {
                try
                {
                    told(state == State.Active, spread);
                }
#pragma warning disable CA1031 // The others are told all the same
                catch (Exception)
#pragma warning restore CA1031
                {
                }
            }
        }
    }

    private void Change(PlannedMaintenance? planned)
    {
        lock (_sync)
        {
            if (planned?.ToJson().ToJsonString() != _planned?.ToJson().ToJsonString())
            {
                _version++;
            }

            _planned = planned;
            _spread = planned?.Spread ?? _spread;
        }

        Follow();
        Watch();
    }

    /// <summary>The maintenance at a time; none once it is over. <see cref="_sync"/> is held.</summary>
    private (PlannedMaintenance? Planned, State State) At(DateTimeOffset now) =>
        _planned is not { } planned || now >= planned.Ends ? (null, State.None)
        : (planned, now < planned.Start ? State.Planned : State.Active);

    private (PlannedMaintenance? Planned, State State) Current()
    {
        lock (_sync)
        {
            return At(_clock());
        }
    }

    /// <summary>Tells the start and the end at their time, whoever asks something of the server.</summary>
    private void Watch()
    {
        lock (_sync)
        {
            _timer?.Dispose();
            _timer = null;
            var now = _clock();
            var (planned, state) = At(now);
            var untold = state != _told.State; // it came since the listeners were told
            if ((planned is null && !untold) || _listeners.Count == 0)
            {
                return;
            }

            var left = planned is null || untold ? TimeSpan.Zero : (state == State.Active ? planned.Ends : planned.Start!.Value) - now;
            var least = TimeSpan.FromMilliseconds(10);
            _timer = new Timer(
                _ =>
                {
                    Follow();
                    Watch();
                },
                null,
                left < least ? least : left > LongestLook ? LongestLook : left,
                Timeout.InfiniteTimeSpan);
        }
    }

    /// <summary>
    /// What the handshake says of it, without its text and what is open, and as planned; its <c>retry</c> is drawn anew
    /// (L-4.4-9). <c>null</c> without one.
    /// </summary>
    internal (PlannedMaintenance Planned, Maintenance Said)? Document()
    {
        DateTimeOffset now;
        PlannedMaintenance? planned;
        State state;
        lock (_sync)
        {
            now = _clock();
            (planned, state) = At(now);
        }

        if (planned is null)
        {
            return null;
        }

        var start = planned.Start!.Value.ToUnixTimeSeconds();
        var end = planned.End?.ToUnixTimeSeconds();
        long? retry = null;
        if (state == State.Active)
        {
            var left = (long)Math.Ceiling((planned.Ends - now).TotalSeconds);
            var spread = (long)planned.Spread.TotalSeconds;

            // Far from the end, often enough to find a server that is back early; near it, after it
            retry = left > 900 ? Draw(300, 300 + Math.Max(600, spread)) : Draw(left + 1, left + spread);
        }

        return (planned, new Maintenance
        {
            Active = state == State.Active,
            Start = ServerTime.FormatRfc3339(start),
            End = end is { } back && back > start && DateTimeOffset.FromUnixTimeSeconds(back) > now ? ServerTime.FormatRfc3339(back) : null,
            Retry = retry,
        });
    }

#pragma warning disable CA5394 // It spreads the clients: nothing depends on nobody guessing it
    private static long Draw(long least, long most) => Random.Shared.NextInt64(least, Math.Min(most, MaintenanceRules.RetryLimit) + 1);
#pragma warning restore CA5394

    /// <summary>Notes that <paramref name="length"/> bytes of a file are sent to a caller: it had begun it, if a maintenance starts.</summary>
    internal void Reads(string caller, string file, long length)
    {
        lock (_sync)
        {
            var until = _clock() + BetweenRanges + TimeSpan.FromSeconds(Math.Min(length / Slowest, int.MaxValue));
            if (_readings.TryGetValue((caller, file), out var known))
            {
                known.Value.Until = known.Value.Until < until ? until : known.Value.Until;
                _order.Remove(known);
                _order.AddLast(known);
                return;
            }

            _readings[(caller, file)] = _order.AddLast(new Reading((caller, file), until));
            if (_order.Count > Readings)
            {
                _readings.Remove(_order.First!.Value.Key);
                _order.RemoveFirst();
            }
        }
    }

    /// <summary>
    /// Whether the caller was reading a file when the maintenance under way started, and may go on: within its
    /// <see cref="PlannedMaintenance.Grace"/> (L-4.4-10).
    /// </summary>
    internal bool Begun(string caller, string file)
    {
        lock (_sync)
        {
            var now = _clock();
            return At(now).Planned is { } planned && now < planned.Start + planned.Grace
                && _readings.TryGetValue((caller, file), out var reading) && reading.Value.Until > planned.Start;
        }
    }
}
