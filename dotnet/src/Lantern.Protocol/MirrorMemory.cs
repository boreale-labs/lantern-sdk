// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>
/// What a client learnt of its server's mirrors, kept an hour and told to nobody (SPEC.md § 19.7): which one lied
/// (L-19.7-10), and how fast each was from here. Keep one per server for as long as the application runs, and give it as
/// <see cref="Sources.Memory"/>. It is safe for concurrent use.
/// </summary>
/// <param name="time">The clock; the system's by default.</param>
public sealed class MirrorMemory(TimeProvider? time = null)
{
    /// <summary>The mirrors it knows, at most.</summary>
    internal const int Limit = 256;

    private static readonly TimeSpan Kept = TimeSpan.FromHours(1);

    private readonly Lock _gate = new();
    private readonly Dictionary<Origin, DateTimeOffset> _liars = [];
    private readonly Dictionary<Origin, (double Rate, DateTimeOffset At)> _rates = [];

    /// <summary>The clock.</summary>
    internal TimeProvider Time { get; } = time ?? TimeProvider.System;

    /// <summary>What it holds: how many liars, how many rates.</summary>
    internal (int Liars, int Rates) Counts
    {
        get
        {
            lock (_gate)
            {
                return (_liars.Count, _rates.Count);
            }
        }
    }

    /// <summary>Notes that the mirror at <paramref name="address"/> gave other bytes than the server's.</summary>
    internal void Lied(string address)
    {
        lock (_gate)
        {
            _liars[Origins.OriginOf(address)] = Time.GetUtcNow();
            Forget(_liars, at => at);
        }
    }

    /// <summary>Whether it did within the hour.</summary>
    internal bool Banned(string address)
    {
        lock (_gate)
        {
            return _liars.TryGetValue(Origins.OriginOf(address), out var at) && Time.GetUtcNow() - at < Kept;
        }
    }

    /// <summary>Notes the bytes per second it gave.</summary>
    internal void Measured(string address, double rate)
    {
        lock (_gate)
        {
            _rates[Origins.OriginOf(address)] = (rate, Time.GetUtcNow());
            Forget(_rates, r => r.At);
        }
    }

    /// <summary>The bytes per second it gave within the hour, <c>null</c> when that is not known.</summary>
    internal double? Rate(string address)
    {
        lock (_gate)
        {
            return _rates.TryGetValue(Origins.OriginOf(address), out var r) && Time.GetUtcNow() - r.At < Kept ? r.Rate : null;
        }
    }

    // Drops the oldest above the limit.
    private static void Forget<T>(Dictionary<Origin, T> known, Func<T, DateTimeOffset> at)
    {
        while (known.Count > Limit)
        {
            known.Remove(known.MinBy(entry => at(entry.Value)).Key);
        }
    }
}
