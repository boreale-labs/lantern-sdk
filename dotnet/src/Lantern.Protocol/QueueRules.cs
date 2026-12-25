// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>
/// Asked when a server that serves so many devices at a time has a file wait (SPEC.md § 25), and each time it says anew where
/// this one stands. <c>true</c> waits, however long, and the file begins or goes on by itself; <c>false</c> gives the place back
/// and throws <see cref="ProblemKind.Queued"/>: the next call goes on from what is kept.
/// </summary>
public delegate Task<bool> QueuePrompt(QueuePlace place, CancellationToken cancellationToken);

/// <summary>
/// The line for a server's files, as a client reads it (SPEC.md § 25). A server that cannot send its files to everyone at a
/// good speed has some devices wait, and tells each its place. It is no failure: the download begins by itself when its turn
/// comes. <see cref="LanternClient"/> does the rest, with a <see cref="ClientOptions.OnQueue"/>; the server's side is
/// <see cref="Server.IFileLine"/>.
/// </summary>
public static partial class QueueRules
{
    /// <summary>The header by which a client says that it can wait its turn.</summary>
    public const string Header = "Lantern-Queue";

    /// <summary>What it says then.</summary>
    public const string Can = "?1";

    /// <summary>The seconds before a client asks again, when an answer does not say.</summary>
    public const int DefaultRetry = 60;

    /// <summary>How long a turn waits for its device at least, in seconds (the event <c>turn</c>, SPEC.md § 18.2).</summary>
    public const int HoldLeast = 10;

    /// <summary>How long it waits at most.</summary>
    public const int HoldMost = 600;

    /// <summary>A <see cref="QueuePlace.State"/>: a file asked now is sent.</summary>
    public const string Free = "free";

    /// <summary>A <see cref="QueuePlace.State"/>: a file asked now would wait.</summary>
    public const string Full = "full";

    /// <summary>A <see cref="QueuePlace.State"/>: this device waits.</summary>
    public const string Waiting = "waiting";

    /// <summary>A <see cref="QueuePlace.State"/>: this device's turn has come.</summary>
    public const string Turn = "turn";

    // An Item of RFC 9651 that is a true boolean; its parameters, of which none is known, are passed over
    [GeneratedRegex(@"^\?1 *(?:;[\x20-\x7e]*)?\z", RegexOptions.CultureInvariant)]
    private static partial Regex Yes();

    /// <summary>Whether a request's <c>Lantern-Queue</c> says that its client can wait.</summary>
    public static bool CanWait(string? header) => header is not null && Yes().IsMatch(header.Trim());

    /// <summary>
    /// What a client reads of its place (L-25.5-5): <c>null</c> when it is absent or of a state this library does not know, and
    /// without the fields that are not of their form or do not go with its state. A place that waits always has its
    /// <c>retry</c>, its <c>keep</c> and its <c>priority</c>.
    /// </summary>
    public static QueuePlace? Read(QueuePlace? said) => said?.State is Free or Full or Waiting or Turn ? Kept(said, DefaultRetry) : null;

    /// <summary>What a client reads of the <c>queue</c> of a 503 <c>queued</c>, whose <c>Retry-After</c> is <paramref name="retryAfter"/>: it always waits.</summary>
    internal static QueuePlace ReadQueued(QueuePlace? said, long? retryAfter) =>
        Kept(said?.State == Waiting ? said : new QueuePlace { State = Waiting }, retryAfter is >= 1 and var after ? after : DefaultRetry);

    private static QueuePlace Kept(QueuePlace said, long retry)
    {
        static long? Within(long? n, long least, long most) => n >= least && n <= most ? n : null;
        var waits = said.State == Waiting;
        var ahead = waits || said.State == Full;
        var again = Within(said.Retry, 1, 300) ?? retry;
        return new QueuePlace
        {
            State = said.State,
            Position = ahead ? Within(said.Position, 1, 1_000_000) : null,
            Wait = ahead ? Within(said.Wait, 0, 604_800) : null,
            Retry = waits ? again : null,
            Keep = waits ? Within(said.Keep, 60, 86_400) ?? (2 * again) : null,
            Priority = waits ? said.Priority == true : null,
            Passes = Within(said.Passes, 0, 1000),
        };
    }

    /// <summary>How long after it was read the server is asked again: its <c>retry</c>, or a minute without one.</summary>
    public static TimeSpan RetryOf(QueuePlace place)
    {
        ArgumentNullException.ThrowIfNull(place);
        return TimeSpan.FromSeconds(place.Retry ?? DefaultRetry);
    }

    /// <summary>
    /// Whether a client may ask for a file's bytes, <paramref name="waited"/> after it read <paramref name="place"/> (as
    /// <see cref="Read"/> gave it, <c>null</c> included). <paramref name="told"/>: the event <c>turn</c> came since (L-25.5-2).
    /// </summary>
    public static bool MayTake(QueuePlace? place, TimeSpan waited, bool told) =>
        place?.State != Waiting || told || waited >= RetryOf(place);
}
