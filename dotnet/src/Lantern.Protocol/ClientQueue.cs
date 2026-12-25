// SPDX-License-Identifier: MIT

namespace Lantern;

// The line for the server's files (SPEC.md § 25): where this device stands in it, when it may ask for a file again, and which
// of the downloads that wait does it for all.
public sealed partial class LanternClient
{
    // How long a download that waits sleeps before it looks again: the event `turn` may come meanwhile, or another one have
    // asked for all.
    private static readonly TimeSpan LineLook = TimeSpan.FromSeconds(1);

    private readonly Line _line = new();

    /// <summary>
    /// Where this device stands in the line for the server's files (SPEC.md § 25), as the server last said; <c>null</c> when
    /// nothing makes it wait. Show <c>position</c> and <c>wait</c>, a hint in seconds, when they are there (Annex B.24).
    /// </summary>
    public QueuePlace? Place => _line.Last;

    /// <summary>
    /// Asks where this device stands now, on a server that offers <c>queue</c> (SPEC.md § 25.2): <see cref="QueueRules.Free"/>,
    /// <see cref="QueueRules.Full"/> (a file asked now would wait), <see cref="QueueRules.Waiting"/> or
    /// <see cref="QueueRules.Turn"/>. It takes no place. <c>null</c> for a state this library does not know.
    /// </summary>
    public Task<QueuePlace?> QueuePlaceAsync(CancellationToken cancellationToken = default) => AskLineAsync("GET", "/queue", cancellationToken);

    /// <summary>
    /// Has this device's place go before the others, for one of the account's <c>passes</c>: only when its user just asked for
    /// it, for this wait (L-25.5-8). Nothing is used when it has priority already.
    /// </summary>
    /// <exception cref="ProblemException"><see cref="ProblemKind.Conflict"/>: there is no place, or no pass left.</exception>
    public Task<QueuePlace?> UseQueuePassAsync(CancellationToken cancellationToken = default) => AskLineAsync("PUT", "/queue/pass", cancellationToken);

    /// <summary>Gives this device's place, or its turn, back: a download was cancelled, or came from elsewhere (L-25.5-6).</summary>
    public async Task LeaveQueueAsync(CancellationToken cancellationToken = default)
    {
        await SendAsync(new Call("queue", "/queue") { Method = "DELETE", Statuses = [], EmptyStatuses = [204] }, cancellationToken).ConfigureAwait(false);
        _line.Said(null);
    }

    private async Task<QueuePlace?> AskLineAsync(string method, string path, CancellationToken cancellationToken)
    {
        var place = QueueRules.Read(await GetAsync(new Call("queue", path) { Method = method }, QueuePlace.FromJson, cancellationToken).ConfigureAwait(false));
        _line.Said(place);
        return place;
    }

    /// <summary>A download that may wait in the line.</summary>
    private sealed class Taker;

    /// <summary>What a download that waits sees of the line at one time.</summary>
    /// <param name="Place">This device's place.</param>
    /// <param name="Reads">How many times it was read.</param>
    /// <param name="Told">Whether the event <c>turn</c> came.</param>
    /// <param name="Left">The time until it looks again: zero when it is the one that asks now, for all that wait.</param>
    private sealed record Standing(QueuePlace? Place, long Reads, bool Told, TimeSpan Left);

    /// <summary>What the server said of this device's place. It is safe for concurrent use.</summary>
    private sealed class Line
    {
        private readonly Lock _gate = new();
        private QueuePlace? _place; // as the server last said; null when nothing makes it wait
        private long _reads; // a download that waits sees that another one read it since
        private int _waiting; // how many downloads wait
        private bool _told; // the event `turn` came: a file may be asked for now
        private TimeSpan _again;
        private Taker? _asker; // the download that asks for all

        internal Func<TimeSpan> Clock { get; set; } = () => TimeSpan.Zero;

        internal QueuePlace? Last
        {
            get
            {
                lock (_gate)
                {
                    return _place;
                }
            }
        }

        /// <summary>Told what the server just said.</summary>
        internal void Said(QueuePlace? place)
        {
            lock (_gate)
            {
                (_place, _told) = (place, false);
                _reads++;
                if (place?.State == QueueRules.Waiting)
                {
                    _again = Clock() + QueueRules.RetryOf(place);
                }

                if (place?.State != QueueRules.Full) // when all would wait again, one asks first
                {
                    _asker = null;
                }
            }
        }

        internal void TurnCame()
        {
            lock (_gate)
            {
                _told = true;
            }
        }

        /// <summary>
        /// Comes before <paramref name="who"/> asks for a file: <c>null</c> when it may. Who gets a time of zero asks for all that
        /// wait (L-25.5-3), until <see cref="Said"/>, <see cref="Served"/> or <see cref="Release"/>.
        /// </summary>
        internal Standing? Look(Taker who)
        {
            lock (_gate)
            {
                var now = new Standing(_place, _reads, _told, LineLook);
                if (_asker is not null && _asker != who)
                {
                    return now;
                }

                if (_place?.State != QueueRules.Waiting)
                {
                    if (_place?.State == QueueRules.Full)
                    {
                        _asker = who;
                    }

                    return null;
                }

                var left = _again - Clock();
                if (_told || left <= TimeSpan.Zero)
                {
                    (left, _asker) = (TimeSpan.Zero, who);
                }

                return now with { Left = left };
            }
        }

        /// <summary>Told that the server sends <paramref name="who"/> a file: nobody waits any more.</summary>
        internal void Served(Taker who)
        {
            lock (_gate)
            {
                if (_asker == who || (_place is not null && _place.State != QueueRules.Waiting))
                {
                    (_place, _told, _asker) = (null, false, null);
                    _reads++;
                }
            }
        }

        /// <summary>Told that the server did not answer who asked for all: later, another time.</summary>
        internal void PutOff(TimeSpan by)
        {
            lock (_gate)
            {
                (_again, _told, _asker) = (Clock() + by, false, null);
            }
        }

        /// <summary>Told that <paramref name="who"/> has done asking, whatever came of it.</summary>
        internal void Release(Taker who)
        {
            lock (_gate)
            {
                _asker = _asker == who ? null : _asker;
            }
        }

        /// <summary>Counts a download that waits, or no longer does, and gives how many do.</summary>
        internal int Waits(int more)
        {
            lock (_gate)
            {
                return _waiting += more;
            }
        }
    }

    /// <summary>Whether the server's file at <paramref name="target"/> waits in its line as <see cref="ClientOptions.OnQueue"/> says.</summary>
    private bool Queues(string target) => _options.OnQueue is not null && FileFamily(target) is not null;

    /// <summary>
    /// Comes before the bytes of the file at <paramref name="target"/> are asked of the server: it waits until this device may ask
    /// (L-25.5-2), however long, <see cref="ClientOptions.OnQueue"/> told of each place it is given. One download asks for all
    /// (L-25.5-3): <paramref name="who"/>, until the answer came or <see cref="Line.Release"/>.
    /// </summary>
    private async Task WaitTurnAsync(Taker who, string sha256, string target, bool others, CancellationToken cancellationToken)
    {
        if (!Queues(target))
        {
            return;
        }

        _line.Waits(1);
        try
        {
            var seen = -1L;
            while (_line.Look(who) is { } now)
            {
                if (now.Place is { State: QueueRules.Waiting } place && now.Reads != seen)
                {
                    seen = now.Reads;
                    if (!await _options.OnQueue!(place, cancellationToken).ConfigureAwait(false))
                    {
                        await GiveUpAsync(place, cancellationToken).ConfigureAwait(false);
                    }
                }

                if (now.Left > TimeSpan.Zero)
                {
                    _options.OnPace?.Report(new PaceHeard(sha256, Source.Server, null, now.Left));
                    await Sleep(now.Left < LineLook ? now.Left : LineLook, cancellationToken).ConfigureAwait(false);
                }
                else if (now.Told || !await AskAgainAsync(others, cancellationToken).ConfigureAwait(false))
                {
                    return;
                }
            }
        }
        finally
        {
            _line.Waits(-1);
        }
    }

    /// <summary>Asks where this device stands, for all that wait; <c>false</c> when the file's own answer will say.</summary>
    private async Task<bool> AskAgainAsync(bool others, CancellationToken cancellationToken)
    {
        long after = QueueRules.DefaultRetry;
        try
        {
            await QueuePlaceAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (ProblemException error) when (error.Kind is ProblemKind.ServerError or ProblemKind.Unavailable or ProblemKind.SlowDown && !(others && error.Status >= 500))
        {
            after = Math.Clamp(error.RetryAfter ?? 0, after, MaintenanceRules.RetryLimit);
        }
        catch (TransportException) when (!others)
        {
            // it did not answer
        }
        catch (LanternException error) when (error is not (PinMismatchException or ProblemException { Kind: ProblemKind.InMaintenance }) && !(others && error is TransportException or ProblemException { Status: >= 500 }))
        {
            return false;
        }

        _line.PutOff(TimeSpan.FromSeconds(after));
        return true;
    }

    /// <summary>The application does not wait: the place goes back, unless another download waits with it.</summary>
    private async Task GiveUpAsync(QueuePlace place, CancellationToken cancellationToken)
    {
        if (_line.Waits(0) <= 1)
        {
            try
            {
                await LeaveQueueAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (LanternException)
            {
                // the server forgets a silent device's place by itself
            }
        }

        throw ProblemException.GivenUp(place);
    }
}
