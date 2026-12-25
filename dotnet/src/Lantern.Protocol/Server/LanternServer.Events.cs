// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// Events (SPEC.md § 18): the journal the server writes, the stream (<c>GET &lt;base&gt;/v1/events</c>) and the long
/// poll (<c>GET &lt;base&gt;/v1/changes?wait=</c>).
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The scope each event asks for (SPEC.md § 18.2); <c>ready</c>, <c>maintenance</c> and <c>shutdown</c> go to every stream.</summary>
    public static IReadOnlyDictionary<string, string> EventScopes { get; } = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["library"] = "library",
        ["request"] = "requests",
        ["save"] = "saves",
        ["pairing"] = "admin",
        ["sync"] = "sync.read",
        ["message"] = "messages",
        ["turn"] = "library",
    };

    /// <summary>The scopes of which a caller must hold one to read events (SPEC.md § 18.2).</summary>
    private static readonly HashSet<string> EventScopeSet = [.. EventScopes.Values];

    private static readonly Regex WaitForm = WaitPattern();

    [GeneratedRegex(@"^[0-9]{1,9}\z", RegexOptions.CultureInvariant)]
    private static partial Regex WaitPattern();

    private int JournalPosition() => _library.Journal?.Position ?? 0;

    /// <summary>What changed in the library (the event <c>library</c>); an open request whose title now has apps is done (SPEC.md § 11).</summary>
    private async Task LibraryChangedAsync(IReadOnlyList<LibraryChange> changes)
    {
        if (changes.Count == 0)
        {
            return;
        }

        Record("library", [], changes: changes);
        if (_requests is { } store)
        {
            await _requestsLock.RunAsync(async () =>
            {
                await SettleRequestsAsync(store, CancellationToken.None).ConfigureAwait(false);
                return 0;
            }).ConfigureAwait(false);
        }
    }

    /// <summary>Records an event, for its type's scope unless the <paramref name="audience"/> says another.</summary>
    private void Record(string type, JsonObject data, EventAudience? audience = null, IReadOnlyList<LibraryChange>? changes = null)
    {
        if (_hub is null)
        {
            return;
        }

        audience ??= new EventAudience();
        var position = JournalPosition(); // read before the store is held: a library may tell of a change while it holds itself
        _hub.Emit(type, data, seq => EventToken(seq, position), audience with { Scope = audience.Scope ?? EventScopes.GetValueOrDefault(type) }, changes);
    }

    /// <summary>
    /// A token of <c>changes</c> and of events: the journal's position and the event's place, in the form of the Python library,
    /// which may have written the events of a store, or read them next.
    /// </summary>
    private string EventToken(int seq, int position) => _forms.Seal("s", new JsonObject
    {
        ["e"] = _library.Journal?.Epoch ?? string.Empty,
        ["n"] = position,
        ["v"] = new JsonArray(_hub!.Epoch, seq),
    });

    /// <summary>The event a stream or a long poll starts after: <paramref name="since"/>'s, or now's; 400 for one never given, 410 for one too old.</summary>
    private int EventStart(string? since)
    {
        var hub = _hub!;
        long seq = 0;
        if (since is null)
        {
            return hub.Seq;
        }

        if (_forms.Open("s", since) is not JsonObject raw)
        {
            throw ServerProblemException.BadRequest("Unknown event id: one this server never gave.");
        }

        // One this server gave that names no event of this journal: given without events, or by a version before this form
        var same = raw["v"] is JsonArray and [JsonValue h, JsonValue v] && h.TryGetValue<string>(out var epoch) && epoch == hub.Epoch
            && v.TryGetValue(out seq);
        if (!same || seq < hub.Floor)
        {
            throw ServerProblemException.Gone("This id is too old: read again, then connect without it.");
        }

        return seq > hub.Seq ? throw ServerProblemException.BadRequest("Unknown event id.") : (int)seq;
    }

    /// <summary>The events after <paramref name="after"/> that <paramref name="caller"/> may see (SPEC.md § 18.2), each with its data for them.</summary>
    private async Task<List<(StoredEvent Event, JsonObject Data)>> VisibleAsync(ServerRequest request, Caller caller, string? platform, int after, CancellationToken ct)
    {
        var found = new List<(StoredEvent, JsonObject)>();
        Hider? hider = null;
        foreach (var e in _hub!.After(after))
        {
            if (e.Event is "shutdown" or "ready")
            {
                continue;
            }

            if (e.Event == "maintenance")
            {
                found.Add((e, e.Data)); // whatever the caller's scopes
                continue;
            }

            if (e.Event == "message" && e.Audience.Scope is null or "messages")
            {
                if (caller.State != CallerState.Frozen && MessageEventFor(caller, e) is { } told)
                {
                    found.Add((e, told));
                }

                continue;
            }

            var scope = e.Audience.Scope ?? EventScopes.GetValueOrDefault(e.Event);

            // The event `request` also goes to the scope admin, whoever's request it is (SPEC.md § 11, L-11-6)
            var adminSees = e.Event == "request" && caller.Scopes.Contains("admin");
            if (scope is null || !(caller.Scopes.Contains(scope) || adminSees) || caller.State == CallerState.Frozen)
            {
                continue;
            }

            if (e.Audience.User is { } user && user != caller.Name && !adminSees)
            {
                continue;
            }

            var eventPlatform = e.Audience.Platform;
            if (platform is not null && eventPlatform is not null && eventPlatform != platform)
            {
                continue;
            }

            if (caller.RatingCap is not null && e.Audience.TitleId is { } titleId && eventPlatform is not null)
            {
                hider ??= await HiderAsync(caller, ct).ConfigureAwait(false);
                if (hider.Hides(eventPlatform, titleId))
                {
                    continue;
                }
            }

            if (e.Event == "turn")
            {
                if (TurnFor(LineKey(request, caller), e) is { } mine)
                {
                    found.Add((e, mine));
                }

                continue;
            }

            if (e.Event == "library")
            {
                var families = new SortedSet<string>(StringComparer.Ordinal);
                var platforms = new SortedSet<string>(StringComparer.Ordinal);
                foreach (var c in e.Changes)
                {
                    if (platform is not null && c.Platform != platform)
                    {
                        continue;
                    }

                    if (caller.RatingCap is not null)
                    {
                        hider ??= await HiderAsync(caller, ct).ConfigureAwait(false);
                        if ((c.TitleId is not null && hider.Hides(c.Platform, c.TitleId)) || (c.Ratings is not null && hider.HidesRated(c.Ratings)))
                        {
                            continue;
                        }
                    }

                    families.Add(c.Family);
                    platforms.Add(c.Platform);
                }

                if (families.Count == 0)
                {
                    continue;
                }

                found.Add((e, new JsonObject
                {
                    ["schema"] = Documents.Schema,
                    ["families"] = new JsonArray([.. families.Select(f => (JsonNode?)f)]),
                    ["platforms"] = new JsonArray([.. platforms.Select(f => (JsonNode?)f)]),
                }));
                continue;
            }

            if (adminSees && e.Audience.User is { } asker)
            {
                var data = e.Data.DeepClone().AsObject();
                data["user"] = asker;
                found.Add((e, data));
                continue;
            }

            found.Add((e, e.Data));
        }

        return found;
    }

    /// <summary>
    /// Whether a stream's caller may still read events (SPEC.md § 18.1, L-18.1-8): its token not revoked, its account
    /// not frozen nor gone. The signature was checked when the stream opened: it is not checked again.
    /// </summary>
    private async Task<Caller?> StillAllowedAsync(ServerRequest request, Caller known, CancellationToken ct)
    {
        try
        {
            var caller = await CallerOfAsync(request, ct, signed: false).ConfigureAwait(false);
            Allow(caller, "events");
            return caller;
        }
        catch (ServerProblemException problem)
        {
            return problem.Maintenance is null ? null : known; // accounts that cannot be read refuse nobody
        }
    }

    /// <summary>One event as the stream writes it: its id, its type and its data on one line.</summary>
    private static byte[] Sse(string id, string name, JsonNode data) =>
        Encoding.UTF8.GetBytes("id: " + id + "\nevent: " + name + "\ndata: " + data.ToJsonString(Plain) + "\n\n");

    /// <summary><c>GET &lt;base&gt;/v1/events</c> (SPEC.md § 18.1): the stream.</summary>
    private Task<ServerReply> EventsAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var options = _eventOptions!;
        var q = Query(request);
        var platform = PlatformOf(request, q, required: false);
        var lastId = request.Headers["Last-Event-ID"]?.Trim();
        var since = q.GetValueOrDefault("since") ?? (string.IsNullOrEmpty(lastId) ? null : lastId);
        var position = JournalPosition();
        var last = EventStart(since);
        var ready = since ?? EventToken(last, position);
        var release = TakeSlot(SlotKey(request), options);

        var headers = new Headers();
        headers.Set("Content-Type", "text/event-stream; charset=utf-8");
        headers.Set("Cache-Control", "no-store");
        headers.Set("X-Accel-Buffering", "no");
        headers.Set("Vary", "Authorization, Lantern-Platform");
        var body = new LiveBody(
            token => Guarded(StreamAsync(request, caller, platform, last, ready, token), request, token),
            release);
        return Task.FromResult(new ServerReply(200, headers, body));
    }

    /// <summary>What a caller's event slots are counted against: its token (a hash of the header) or its address.</summary>
    private static string SlotKey(ServerRequest request)
    {
        var authorization = request.Headers["Authorization"];
        return !string.IsNullOrEmpty(authorization)
            ? "t:" + Digests.Sha256Hex(Encoding.UTF8.GetBytes(authorization))
            : "a:" + Unmap(request.Remote);
    }

    /// <summary>
    /// A slot of <paramref name="key"/>, for a stream or a waiting long poll (SPEC.md § 18.4): 429 beyond
    /// <c>limits.event_streams</c>. Returns what frees it, which frees it once whatever the number of calls.
    /// </summary>
    private Action TakeSlot(string key, EventOptions options)
    {
        lock (_openStreams)
        {
            var held = _openStreams.GetValueOrDefault(key);
            if (held >= options.Streams)
            {
                throw ServerProblemException.SlowDown(
                    Math.Min(options.Heartbeat, 5), Text.Format($"At most {options.Streams} event streams at once for a token (SPEC.md § 18.4)."));
            }

            _openStreams[key] = held + 1;
        }

        var freed = 0;
        return () =>
        {
            if (Interlocked.Exchange(ref freed, 1) != 0)
            {
                return;
            }

            lock (_openStreams)
            {
                var n = _openStreams.GetValueOrDefault(key, 1) - 1;
                if (n <= 0)
                {
                    _openStreams.Remove(key);
                }
                else
                {
                    _openStreams[key] = n;
                }
            }
        };
    }

    /// <summary>Reads <paramref name="inner"/> to its end, and tells <see cref="ServerOptions.OnError"/> of what fails in it.</summary>
    private async IAsyncEnumerable<ReadOnlyMemory<byte>> Guarded(
        IAsyncEnumerable<ReadOnlyMemory<byte>> inner, ServerRequest request, [EnumeratorCancellation] CancellationToken ct)
    {
        await using var chunks = inner.GetAsyncEnumerator(ct);
        while (true)
        {
            bool more;
            try
            {
                more = await chunks.MoveNextAsync().ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                yield break;
            }
#pragma warning disable CA1031 // A stream that fails ends: the client connects again
            catch (Exception error)
#pragma warning restore CA1031
            {
                try
                {
                    _onError?.Invoke(request, error);
                }
#pragma warning disable CA1031 // A hook that fails changes nothing for the caller
                catch (Exception)
#pragma warning restore CA1031
                {
                }

                yield break;
            }

            if (!more)
            {
                yield break;
            }

            yield return chunks.Current;
        }
    }

    private async IAsyncEnumerable<ReadOnlyMemory<byte>> StreamAsync(
        ServerRequest request, Caller first, string? platform, int from, string ready, [EnumeratorCancellation] CancellationToken ct)
    {
        var hub = _hub!;
        var options = _eventOptions!;
        var current = first;
        var last = from;
        yield return Encoding.UTF8.GetBytes(Text.Format($"retry: {options.Retry * 1000}\n\n"));
        yield return Sse(ready, "ready", new JsonObject { ["schema"] = Documents.Schema });
        // Not the time of day, which a machine that sets its clock moves
        var opened = Stopwatch.GetTimestamp();
        var lifetime = TimeSpan.FromSeconds(options.Lifetime);
        var beat = opened;
        // Heartbeat is the longest silence promised (L-18.1-6): the line leaves a fifth sooner, which leaves a slow
        // machine and the network the time to carry it
        var beating = TimeSpan.FromSeconds(options.Heartbeat) * 0.8;
        while (!ct.IsCancellationRequested)
        {
            var over = Closes(current, "events"); // asked first: what announces it is then told, and is among the events read next
            Maintenance.Follow();
            var position = JournalPosition();
            var top = hub.Seq;
            foreach (var (e, data) in await VisibleAsync(request, current, platform, last, ct).ConfigureAwait(false))
            {
                if (e.Seq > top)
                {
                    break;
                }

                yield return Sse(e.Id, e.Event, data);
                beat = Stopwatch.GetTimestamp();
            }

            last = top;
            if (hub.Stopping is { } retry)
            {
                yield return Sse(EventToken(last, position), "shutdown", new JsonObject { ["schema"] = Documents.Schema, ["retry"] = retry });
                yield break;
            }

            if (over)
            {
                yield break;
            }

            if (Stopwatch.GetElapsedTime(beat) >= beating)
            {
                yield return Encoding.UTF8.GetBytes(": heartbeat\n\n");
                beat = Stopwatch.GetTimestamp();
            }

            if (Stopwatch.GetElapsedTime(opened) >= lifetime)
            {
                yield break;
            }

            var left = beating - Stopwatch.GetElapsedTime(beat);
            await hub.WaitAsync(last, left < TimeSpan.FromMilliseconds(50) ? TimeSpan.FromMilliseconds(50) : left, ct).ConfigureAwait(false);

            // Before anything more is read for it: its account may have been deleted, and another made with the same name
            var still = await StillAllowedAsync(request, current, ct).ConfigureAwait(false);
            if (still is null)
            {
                yield break;
            }

            current = still;
        }
    }

    /// <summary>
    /// <c>GET &lt;base&gt;/v1/changes?since=&amp;wait=</c> (SPEC.md § 18.3): the events after <c>since</c> that the caller
    /// may see, as soon as one comes or <c>wait</c> ran out.
    /// </summary>
    private async Task<ServerReply> LongPollAsync(ServerRequest request, Caller caller, Dictionary<string, string> q, string wait, CancellationToken ct)
    {
        Allow(caller, "events");
        var hub = _hub!;
        var options = _eventOptions!;
        var since = q.GetValueOrDefault("since");
        if (since is null || !WaitForm.IsMatch(wait))
        {
            throw ServerProblemException.BadRequest("wait is a whole number of seconds, from 0, with since (SPEC.md § 18.3).");
        }

        var platform = PlatformOf(request, q, required: false);
        var start = EventStart(since);

        // Of a journal that is gone, the changes since the token cannot be told: 410
        var journal = Allows(caller, ScopeOfFamily("changes")) ? _library.Journal : null;
        int ChangesAfter() => SincePosition("s", since, journal.Epoch, journal.Oldest, journal.Position);
        if (journal is not null)
        {
            ChangesAfter();
        }

        var seconds = int.Parse(wait, System.Globalization.CultureInfo.InvariantCulture);
        var limit = TimeSpan.FromSeconds(Math.Min(seconds, options.Wait));
        var asked = Stopwatch.GetTimestamp();
        List<(StoredEvent Event, JsonObject Data)> found;
        int top;
        // A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4), counted apart.
        var release = TakeSlot("p:" + SlotKey(request), options);
        try
        {
            while (true)
            {
                top = hub.Seq;
                var seen = top;
                found = [.. (await VisibleAsync(request, caller, platform, start, ct).ConfigureAwait(false)).Where(f => f.Event.Seq <= seen)];
                var left = limit - Stopwatch.GetElapsedTime(asked);
                if (found.Count > 0 || left <= TimeSpan.Zero || hub.Stopping is not null)
                {
                    break;
                }

                await hub.WaitAsync(top, left, ct).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();

                // Its account may have been deleted meanwhile, and another made with the same name: 401, or 403 when it is frozen
                caller = await CallerOfAsync(request, ct, signed: false).ConfigureAwait(false);
                Allow(caller, "events");
            }
        }
        finally
        {
            release();
        }

        IReadOnlyList<App> added = [];
        IReadOnlyList<string> removed = [];
        var position = JournalPosition();
        if (journal is not null && Allows(caller, ScopeOfFamily("changes")))
        {
            var changes = await journal.AppChangesAsync(ChangesAfter(), platform, ct).ConfigureAwait(false);
            var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
            added = [.. changes.Added.Where(a => a.Platform != "web" && !hider.Hides(a.Platform, a.TitleId)).Select(Complete)];
            removed = changes.Removed;
        }

        var document = new Changes
        {
            Schema = Documents.Schema,
            Added = added,
            Removed = removed,
            Since = found.Count == 0 ? EventToken(top, position) : found[^1].Event.Id,
        }.ToJson();
        document["events"] = new JsonArray([.. found.Select(f => (JsonNode?)new JsonObject
        {
            ["id"] = f.Event.Id,
            ["event"] = f.Event.Event,
            ["data"] = f.Data.DeepClone(),
        })]);
        var reply = JsonReply(request, 200, document);
        reply.Headers.Set("Cache-Control", "no-store");
        reply.Headers.Remove("ETag");
        return reply;
    }
}
