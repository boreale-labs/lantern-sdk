// SPDX-License-Identifier: MIT

namespace Lantern;

// What slows a file and who says so (SPEC.md § 6.7), and the waits a server or a mirror asks for (Annex B.2).
public sealed partial class LanternClient
{
    /// <summary>How a wait is waited; the tests make it shorter.</summary>
    internal Func<TimeSpan, CancellationToken, Task> Sleep { get; set; } = Task.Delay;

    /// <summary>What a file's answer says of its pace: a mirror and a peer know no account (L-6.7-6).</summary>
    private static Pace? PaceOf(Headers headers, bool server)
    {
        var pace = Transfers.ReadPace(headers[Transfers.PaceHeader]);
        return server ? pace : pace?.ToldToAnyone();
    }

    // Tells what an answer says of the bytes that begin.
    private void Hear(string sha256, Source source, TransportResponse response)
    {
        if (response.Status is 200 or 206)
        {
            _options.OnPace?.Report(new PaceHeard(sha256, source, PaceOf(response.Headers, source == Source.Server), TimeSpan.Zero));
        }
    }

    /// <summary>Waits as <paramref name="source"/> asked, which is told every second.</summary>
    private async Task PauseAsync(string sha256, Source source, Pace? pace, TimeSpan wait, CancellationToken cancellationToken)
    {
        var longest = _options.OnPace is null ? TimeSpan.FromDays(1) : TimeSpan.FromSeconds(1);
        while (wait > TimeSpan.Zero)
        {
            _options.OnPace?.Report(new PaceHeard(sha256, source, pace, wait));
            var step = wait < longest ? wait : longest;
            await Sleep(step, cancellationToken).ConfigureAwait(false);
            wait -= step;
        }
    }

    private Later NewLater(TimeProvider time) => new(_options.Patience, time, Jitter);

    /// <summary>
    /// Who asked to come back later, and when (Annex B.2): a 429, or a 503 with <c>Retry-After</c>, is a wait and not a
    /// failure. The wait is what <c>Retry-After</c> says, or longer: it doubles each time, with some jitter.
    /// </summary>
    internal sealed class Later(TimeSpan patience, TimeProvider time, Func<double> jitter)
    {
        // The first wait after a 429 that says no time.
        private const long FirstMs = 1000;

        private readonly Dictionary<string, Held> _held = [];

        /// <summary>Whether an error asks to come back later. A maintenance, or a turn, is waited for as the application says, however long.</summary>
        internal static bool Asked(Exception error) => error is ProblemException { Status: 429 } or ProblemException { Status: 503, RetryAfter: not null, Kind: not (ProblemKind.InMaintenance or ProblemKind.Queued) };

        /// <summary>
        /// Leaves <paramref name="url"/> alone for the time <paramref name="error"/> asks for; <c>false</c> when it asks for
        /// none. Nor for the server's own, or any when <paramref name="patient"/>, once more than the client's patience was asked for without a byte: when to come back
        /// is then the caller's to say.
        /// </summary>
        internal bool Holds(string url, Exception error, bool server, bool patient = false)
        {
            if (!Asked(error) || error is not ProblemException problem)
            {
                return false;
            }

            if (!_held.TryGetValue(url, out var held))
            {
                _held[url] = held = new Held();
            }

            var wait = TimeSpan.FromSeconds(Math.Max(held.Backoff.Next(FirstMs, jitter()), problem.RetryAfter ?? 0));
            if ((server || patient) && held.Waited + wait > patience)
            {
                return false;
            }

            (held.Since, held.Wait, held.Waited) = (time.GetTimestamp(), wait, held.Waited + wait);
            held.Pace = server ? problem.Pace : problem.Pace?.ToldToAnyone();
            return true;
        }

        /// <summary>The time before <paramref name="url"/> may be asked again.</summary>
        internal TimeSpan Left(string url)
        {
            var left = _held.TryGetValue(url, out var held) ? held.Wait - time.GetElapsedTime(held.Since) : TimeSpan.Zero;
            return left > TimeSpan.Zero ? left : TimeSpan.Zero;
        }

        /// <summary>What it said of its pace when it asked to wait.</summary>
        internal Pace? PaceOf(string url) => _held.GetValueOrDefault(url)?.Pace;

        /// <summary>Told that bytes came from it.</summary>
        internal void Came(string url) => _held.Remove(url);

        private sealed class Held
        {
            internal Backoff Backoff { get; } = new();

            internal long Since { get; set; }

            internal TimeSpan Wait { get; set; }

            internal TimeSpan Waited { get; set; }

            internal Pace? Pace { get; set; }
        }
    }
}
