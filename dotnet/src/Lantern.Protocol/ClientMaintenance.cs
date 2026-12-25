// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using System.Text.Json;

namespace Lantern;

// What a client knows of its server's maintenance (SPEC.md § 4.4), and what waits for its end: which families are asked
// nothing (L-4.4-16), and when the handshake is read again (L-4.4-17, L-18.2-4).
[SuppressMessage("Reliability", "CA1001", Justification = "_asking never makes a wait handle: there is nothing to dispose of.")]
public sealed partial class LanternClient
{
    private readonly Waiting _waiting = new();

    // Held by the call that asks whether a maintenance is over: one after the other.
    private readonly SemaphoreSlim _asking = new(1, 1);

    /// <summary>The time of the maintenance's waits; the tests make it their own.</summary>
    internal Func<TimeSpan> Elapsed
    {
        get => _waiting.Clock;
        set => _waiting.Clock = _line.Clock = value;
    }

    /// <summary>
    /// The server's maintenance (SPEC.md § 4.4), planned or under way, as it last said; <c>null</c> without one. Its fields are
    /// the ones it may give: show <c>end</c> as a hope and <c>text</c> as plain text (L-4.4-14).
    /// </summary>
    public Maintenance? Maintenance => _waiting.Last.Said;

    /// <summary>
    /// How long before <see cref="HandshakeAsync"/> is to be called again because of a maintenance, by an application that
    /// shows it: zero when it is time, <c>null</c> when nothing asks for it. Calls that wait do it by themselves.
    /// </summary>
    public TimeSpan? HandshakeDue => _waiting.Due();

    /// <summary>What the server said of its maintenance. It is safe for concurrent use.</summary>
    private sealed class Waiting
    {
        private readonly Lock _gate = new();
        private Maintenance? _said; // planned or under way
        private long _reads; // how many times it was read: who waited sees that another call read it since
        private TimeSpan _at; // when it was last read
        private TimeSpan? _again; // when an event has the handshake read again

        // The device's, not the server's
        internal Func<TimeSpan> Clock { get; set; } = () => Stopwatch.GetElapsedTime(0);

        internal (Maintenance? Said, long Reads) Last
        {
            get
            {
                lock (_gate)
                {
                    return (_said, _reads);
                }
            }
        }

        /// <summary>Told what the server just said of its maintenance.</summary>
        internal void Keep(Maintenance? found)
        {
            lock (_gate)
            {
                (_said, _at, _again) = (found, Clock(), null);
                _reads++;
            }
        }

        /// <summary>Told of the event <c>maintenance</c>: the handshake is read again, after a wait of its own (L-18.2-4).</summary>
        internal void Announced(TimeSpan wait)
        {
            lock (_gate)
            {
                var due = Clock() + wait;
                _again = _again < due ? _again : due;
            }
        }

        /// <summary>How long before the handshake is to be read again, <c>null</c> when nothing asks for it.</summary>
        internal TimeSpan? Due()
        {
            lock (_gate)
            {
                return DueLocked();
            }
        }

        private TimeSpan? DueLocked()
        {
            var at = _again;
            if (_said is { Active: true } && _at + MaintenanceRules.RetryOf(_said) is var asked && !(at < asked))
            {
                at = asked;
            }

            return at is not { } due ? null : due > Clock() ? due - Clock() : TimeSpan.Zero;
        }

        /// <summary>How long a call of <paramref name="family"/> waits: <c>null</c> when it does not, zero when the handshake is read first.</summary>
        internal TimeSpan? Holds(string? family)
        {
            lock (_gate)
            {
                if (family is null)
                {
                    return null;
                }

                if (_again <= Clock())
                {
                    return TimeSpan.Zero;
                }

                return MaintenanceRules.MayAsk(_said, family, TimeSpan.MinValue) ? null : DueLocked();
            }
        }
    }

    // What the events `maintenance` and `turn` ask for, if this is one.
    internal void Announced(ServerEvent item)
    {
        if (item.Event == "turn")
        {
            _line.TurnCame(); // the files that wait are asked for now (L-25.5-2)
        }

        if (item.Event == "maintenance")
        {
            Span<byte> random = stackalloc byte[4];
            _options.Entropy(random);
            _waiting.Announced(MaintenanceRules.EventWait(
                item.Data.TryGetProperty("spread", out var spread) ? spread : default(JsonElement?), BitConverter.ToUInt32(random) / (double)uint.MaxValue));
        }
    }

    /// <summary>
    /// Comes before a call of <paramref name="family"/>: the error of the maintenance when it waits (L-4.4-16); the handshake
    /// first when it is time, once for all that waits (L-4.4-17). <paramref name="seen"/>: the call waited since that reading.
    /// </summary>
    private async Task EnterAsync(string? family, CancellationToken cancellationToken, long? seen = null)
    {
        if (seen is null && _waiting.Holds(family) is null)
        {
            return;
        }

        await _asking.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_waiting.Last.Reads == seen || _waiting.Holds(family) == TimeSpan.Zero)
            {
                await HandshakeAsync(cancellationToken).ConfigureAwait(false);
            }

            if (_waiting.Holds(family) is not null)
            {
                throw HeldBack();
            }
        }
        finally
        {
            _asking.Release();
        }
    }

    /// <summary>The error of a call that waits for the end of a maintenance, without asking the server.</summary>
    private ProblemException HeldBack()
    {
        var said = _waiting.Last.Said;
        var retry = (long)Math.Clamp(Math.Ceiling((_waiting.Due() ?? TimeSpan.Zero).TotalSeconds), 1, MaintenanceRules.RetryLimit);
        var now = new Maintenance { Active = true, Start = said?.Start, End = said?.End, Text = said?.Text, Open = said?.Open ?? [], Retry = retry };
        var problem = new Problem
        {
            Schema = Documents.Schema,
            Type = "https://lantern.boreale.dev/errors/maintenance",
            Title = "Maintenance",
            Status = 503,
            Code = "maintenance",
            Detail = now.Text,
            Maintenance = now,
        };
        return ProblemException.InMaintenance(problem, now);
    }

    /// <summary>
    /// The error of an answer of the server's own; its maintenance, or this device's place, is kept when it says one. A mirror's
    /// or a peer's is never the server's.
    /// </summary>
    private LanternException Refusal(string what, int status, Headers headers, byte[] body)
    {
        var error = Error(what, status, headers, body);
        if (error is ProblemException { Kind: ProblemKind.InMaintenance } said)
        {
            _waiting.Keep(said.Maintenance);
        }
        else if (error is ProblemException { Kind: ProblemKind.Queued } queued)
        {
            _line.Said(queued.Queue);
        }

        return error;
    }

    // The error of a file's address, which is the server's or not: another host's 503 says nothing of the server's maintenance.
    private LanternException FileRefusal(string target, string what, int status, Headers headers, byte[] body) =>
        Origins.OnOrigin(target, _server) ? Refusal(what, status, headers, body) : Error(what, status, headers, status == 503 ? [] : body);

    /// <summary>
    /// Waits for the end of the maintenance that stopped the file at <paramref name="target"/>, as
    /// <see cref="ClientOptions.OnMaintenance"/> says; throws its error otherwise. A server that is off meanwhile is waited for
    /// too.
    /// </summary>
    private async Task WaitOverAsync(string sha256, string target, ProblemException said, CancellationToken cancellationToken)
    {
        var family = FileFamily(target);
        var second = TimeSpan.FromSeconds(1);
        bool Due() => _waiting.Holds(family) == TimeSpan.Zero;
        while (_options.OnMaintenance is { } prompt && await prompt(said.Maintenance!, cancellationToken).ConfigureAwait(false))
        {
            var seen = _waiting.Last.Reads;
            var late = Due(); // it did not answer: a whole wait again
            for (var left = TimeSpan.FromSeconds(said.RetryAfter ?? MaintenanceRules.DefaultRetry); left > TimeSpan.Zero; left -= second)
            {
                if (_waiting.Last.Reads != seen || (!late && Due()))
                {
                    break; // an event may say meanwhile that it is over
                }

                _options.OnPace?.Report(new PaceHeard(sha256, Source.Server, null, left));
                await Sleep(left < second ? left : second, cancellationToken).ConfigureAwait(false);
            }

            try
            {
                await EnterAsync(family, cancellationToken, seen).ConfigureAwait(false);
                return;
            }
            catch (ProblemException again) when (again.Kind == ProblemKind.InMaintenance)
            {
                said = again;
            }
            catch (LanternException off) when (off is TransportException or UnexpectedResponseException
                or ProblemException { Kind: ProblemKind.ServerError or ProblemKind.Unavailable or ProblemKind.SlowDown })
            {
                // the same maintenance, until the server says otherwise
            }
        }

        ExceptionDispatchInfo.Throw(said);
    }

    /// <summary>The family of a call; <c>null</c> for one that no maintenance closes.</summary>
    private string? FamilyOf(Call call) => call switch
    {
        { WellKnown: true } => null,
        { Url: null } => MaintenanceRules.FamilyOf(call.Path, call.Query.Exists(q => q.Name == "wait")),
        { File: true } => FileFamily(call.Url),
        _ => FamilyAt(call.Url),
    };

    // The family of an address of the server's; null for one that no maintenance closes, or of another host.
    private string? FamilyAt(string address)
    {
        var root = _base + "/v1/";
        return _base is not null && Origins.OnOrigin(address, _server) && new Uri(address) is var url
            && url.AbsolutePath.StartsWith(root, StringComparison.Ordinal)
            ? MaintenanceRules.FamilyOf(url.AbsolutePath[root.Length..], url.Query.TrimStart('?').Split('&').Any(q => q.Split('=')[0] == "wait"))
            : null;
    }

    // The family of the address a document gives for a file: `library` for one of the server's that is not below the base.
    private string? FileFamily(string address) => Origins.OnOrigin(address, _server) ? FamilyAt(address) ?? "library" : null;
}
