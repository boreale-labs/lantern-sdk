// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>The line for the files (SPEC.md § 25): what <see cref="ServerOptions.Queue"/> is asked, and what is said of it.</summary>
public sealed partial class LanternServer
{
    private volatile IFileLine? _queue;

    /// <summary>The line for the files, <see cref="ServerOptions.Queue"/> at first: it may be changed, or removed with <c>null</c>, while the server runs.</summary>
    public IFileLine? Queue
    {
        get => _queue;
        set => _queue = value;
    }

    /// <summary>
    /// Says that a turn has come for a device, the <see cref="LineCaller.Key"/> of its caller, and waits <paramref name="hold"/>
    /// seconds for it (10 to 600): it learns it by the event <c>turn</c> (SPEC.md § 18.2), when it listens, and asks for its file
    /// again without waiting. Nothing without <see cref="ServerOptions.Events"/>.
    /// </summary>
    public void TurnCame(string key, int hold)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentOutOfRangeException.ThrowIfLessThan(hold, QueueRules.HoldLeast);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(hold, QueueRules.HoldMost);
        Record("turn", new JsonObject { ["schema"] = Documents.Schema, ["hold"] = hold, ["key"] = key });
    }

    /// <summary>What a device is told of a turn: its own alone, without the key.</summary>
    private static JsonObject? TurnFor(string key, StoredEvent e) =>
        e.Data["key"] is JsonValue said && said.TryGetValue<string>(out var whose) && whose == key
            ? new JsonObject { ["schema"] = Documents.Schema, ["hold"] = e.Data["hold"]?.DeepClone() }
            : null;

    /// <summary>What the line knows a caller by: its device, else its token, else the address it calls from (SPEC.md § 25.2).</summary>
    private string LineKey(ServerRequest request, Caller caller) => caller.DeviceId is { } id
        ? "d:" + id
        : "h:" + Digests.Sha256Hex(Encoding.UTF8.GetBytes(Uid + " " + SlotKey(request)))[..32];

    private LineCaller LineCallerOf(ServerRequest request, Caller caller) =>
        new(LineKey(request, caller), caller.Name, caller.DeviceId, AddressOf(request));

    /// <summary>
    /// Asks the line before <paramref name="length"/> bytes of a file: throws the 503 that says its place to a client that can
    /// wait. <c>true</c>: the caller waits, but its client cannot, and gets the bytes (L-25.1-5).
    /// </summary>
    private async Task<bool> InLineAsync(ServerRequest request, Caller caller, LibraryFile file, long length, CancellationToken ct)
    {
        if (Queue is not { } line)
        {
            return false;
        }

        var waits = QueueRules.CanWait(request.Headers[QueueRules.Header]);
        QueuePlace? place;
        try
        {
            place = await line.PlaceAsync(LineCallerOf(request, caller), new LineFile(file.Sha256, file.Size, length, waits), ct).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not ServerProblemException && (error is not OperationCanceledException || !ct.IsCancellationRequested))
#pragma warning disable CA1031 // the application's line: whatever it throws costs no file
        {
            _onError?.Invoke(request, error);
            return false;
        }
#pragma warning restore CA1031

        if (place?.State != QueueRules.Waiting)
        {
            return false;
        }

        return waits ? throw ServerProblemException.Queued(PlaceOf(place)) : true;
    }

    /// <summary>
    /// What is said of a place (SPEC.md § 25.1, § 25.2): only what goes with its state and is of its form. One that waits always
    /// has its <c>retry</c> and its <c>keep</c>, twice as long at least.
    /// </summary>
    private static QueuePlace PlaceOf(QueuePlace place, long? schema = null)
    {
        var said = QueueRules.Read(place)
            ?? throw new InvalidOperationException(Text.Format($"the state of a place is free, full, waiting or turn, not \"{place.State}\""));
        return new QueuePlace
        {
            Schema = schema,
            State = said.State,
            Position = said.Position,
            Wait = said.Wait,
            Retry = said.Retry,
            Keep = said.Keep is { } keep ? Math.Max(keep, Math.Max(60, 2 * said.Retry!.Value)) : null,
            Priority = said.Priority == true ? true : null,
            Passes = said.Passes,
        };
    }

    /// <summary><c>GET</c> and <c>DELETE &lt;base&gt;/v1/queue</c>: where the caller's device stands, and giving its place back.</summary>
    private async Task<ServerReply> QueueAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        var line = LineOffered();
        if (request.Method != "DELETE")
        {
            return PlaceReply(request, await line.LookAsync(LineCallerOf(request, caller), ct).ConfigureAwait(false));
        }

        await line.LeaveAsync(LineCallerOf(request, caller), ct).ConfigureAwait(false);
        var headers = new Headers();
        SetCaching(headers, request);
        headers.Set("Cache-Control", "no-store");
        return new ServerReply(204, headers);
    }

    /// <summary><c>PUT &lt;base&gt;/v1/queue/pass</c>.</summary>
    private async Task<ServerReply> QueuePassAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        var place = await LineOffered().UsePassAsync(LineCallerOf(request, caller), ct).ConfigureAwait(false);
        return place is null
            ? throw new ServerProblemException(409, "conflict", "This device has no place to put forward, or no pass is left.")
            : PlaceReply(request, place);
    }

    // It may have been removed since the route was found
    private IFileLine LineOffered() => Queue ?? throw ServerProblemException.NotFound("No such route on this server.");

    private static ServerReply PlaceReply(ServerRequest request, QueuePlace place)
    {
        var reply = JsonReply(request, 200, PlaceOf(place, Documents.Schema).ToJson());
        reply.Headers.Set("Cache-Control", "no-store"); // it is of the moment (L-25.2-4)
        return reply;
    }
}
