// SPDX-License-Identifier: MIT

using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Lantern.Demo;
using Lantern.Server;

namespace Lantern.Tests;

/// <summary>
/// Another console that has a library's files (SPEC.md § 19.4): it gives one to who holds a grant of its server's, or a permit
/// that its <see cref="Holder"/> admits (§ 27.4), its chunk index too, and its card (§ 27.5).
/// </summary>
internal sealed class ConsolePeer
{
    /// <summary>The <c>uid</c> it announces.</summary>
    public const string Uid = "6b0e2f7a-4c1d-4e5b-9a38-7d2c5f1e0b94";

    private readonly Dictionary<string, int> _asked = [];
    private long _second;

    /// <summary>The bytes it has, by SHA-256.</summary>
    public Dictionary<string, byte[]> Files { get; } = [];

    /// <summary>Their chunk indexes.</summary>
    public Dictionary<string, byte[]> Indexes { get; } = [];

    /// <summary>The grant keys it knows, by its servers' <c>uid</c>.</summary>
    public Dictionary<string, string> Keys { get; init; } = [];

    /// <summary>Admits who holds a permit; <c>null</c> for a peer that takes none.</summary>
    public Holder? Holder { get; set; }

    /// <summary>Its server's word for its certificate.</summary>
    public string? Card { get; set; }

    /// <summary>The requests a second that it answers to one address.</summary>
    public int Rate { get; init; } = 30;

    /// <summary>A peer that has every app of <paramref name="library"/>, and their chunk indexes.</summary>
    public static async Task<ConsolePeer> OfAsync(LanternLibrary library, SigningKey grants, int rate = 30)
    {
        var peer = new ConsolePeer { Keys = { [DemoLibrary.Uid] = grants.PublicKeyBase64 }, Rate = rate };
        foreach (var app in await library.AppsAsync())
        {
            var file = await library.FileAsync(app.File[(app.File.LastIndexOf('/') + 1)..]);
            await using var stream = file.Open(0, file.Size);
            var data = new byte[file.Size];
            await stream.ReadExactlyAsync(data);
            peer.Files[app.Sha256] = data;
            if (await library.ChunksAsync(app.Sha256) is { } index)
            {
                peer.Indexes[app.Sha256] = index;
            }
        }

        return peer;
    }

    private static ServerReply Answer(int status, string kind, byte[] body) =>
        new(status, new Headers().Set("Content-Type", kind).Set("Content-Length", FormattableString.Invariant($"{body.Length}")), new BytesBody(body));

    private static ServerReply Refuse(int status, string code)
    {
        var said = new JsonObject { ["schema"] = 1, ["type"] = "about:blank", ["title"] = code, ["status"] = status, ["code"] = code };
        var reply = Answer(status, "application/problem+json", Encoding.UTF8.GetBytes(said.ToJsonString()));
        if (status == 429)
        {
            reply.Headers.Set("Retry-After", "1");
        }

        return reply;
    }

    // The bytes that a Range of one part asks; null without one that can be served.
    private static (int Start, int End)? Part(string? header, int size)
    {
        if (header is null || !header.StartsWith("bytes=", StringComparison.Ordinal) || size == 0)
        {
            return null;
        }

        var ends = header[6..].Split('-');
        if (ends[0].Length == 0)
        {
            return int.TryParse(ends[1], out var tail) ? (Math.Max(0, size - tail), size - 1) : null;
        }

        var start = int.Parse(ends[0], System.Globalization.CultureInfo.InvariantCulture);
        var end = int.TryParse(ends[1], out var last) ? Math.Min(last, size - 1) : size - 1;
        return start <= end ? (start, end) : null;
    }

    /// <summary>A file as it is, or the part of it that is asked.</summary>
    public static ServerReply Serve(string? range, string? sha, byte[] data, bool index)
    {
        var kind = index ? "application/json" : "application/octet-stream";
        var part = Part(range, data.Length);
        var reply = part is var (start, end) ? Answer(206, kind, data[start..(end + 1)]) : Answer(200, kind, data);
        if (part is { } place)
        {
            reply.Headers.Set("Content-Range", FormattableString.Invariant($"bytes {place.Start}-{place.End}/{data.Length}"));
        }

        if (!index)
        {
            reply.Headers.Set("Repr-Digest", Digests.FormatDigest(sha!));
        }

        return reply;
    }

    private bool Busy(string address)
    {
        lock (_asked)
        {
            var now = Environment.TickCount64;
            if (now - _second >= 1000)
            {
                _second = now;
                _asked.Clear();
            }

            return (_asked[address] = _asked.GetValueOrDefault(address) + 1) > Rate;
        }
    }

    // Why the caller may not have the file: its answer; null when it may.
    private async Task<ServerReply?> RefusedAsync(ServerRequest request, string sha)
    {
        if (Holder is not null && request.Headers.Contains(OfflineRules.PermitHeader))
        {
            return await Holder.RefuseAsync(request, sha);
        }

        var grant = PeerRules.VerifyGrant(request.Headers["Lantern-Grant"] ?? string.Empty, Keys, DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        return grant?.Sha256 == sha ? null : Refuse(403, "forbidden");
    }

    private async Task<ServerReply> RouteAsync(ServerRequest request)
    {
        if (Busy(request.Remote ?? string.Empty))
        {
            return Refuse(429, "slow_down");
        }

        const string V1 = DemoLibrary.Base + "/v1/";
        var path = request.Path.StartsWith(V1, StringComparison.Ordinal) ? request.Path[V1.Length..] : string.Empty;
        if (path == "offline/cards/" + DemoLibrary.Uid && Card is { } card)
        {
            return Answer(200, "application/json", Encoding.UTF8.GetBytes(new JsonObject { ["schema"] = 1, ["card"] = card }.ToJsonString()));
        }

        var index = path.StartsWith("chunks/sha256/", StringComparison.Ordinal);
        if (!index && !path.StartsWith("blobs/sha256/", StringComparison.Ordinal))
        {
            return Refuse(404, "not_found");
        }

        var sha = path[(path.LastIndexOf('/') + 1)..];
        return await RefusedAsync(request, sha) is { } refused ? refused
            : (index ? Indexes : Files).TryGetValue(sha, out var data) ? Serve(request.Headers["Range"], sha, data, index)
            : Refuse(404, "not_found");
    }

    /// <summary>The answer to a <c>GET</c> or a <c>HEAD</c>.</summary>
    public async Task<ServerReply> HandleAsync(ServerRequest request)
    {
        var reply = await RouteAsync(request);
        if (Holder is not null)
        {
            reply.Headers.Set("Date", Holder.Date);
        }

        return request.Method == "HEAD" ? new ServerReply(reply.Status, reply.Headers) : reply;
    }

    /// <summary>Answers the datagrams that ask for peers (SPEC.md § 19.5), for one that listens on <paramref name="port"/> in plain HTTP.</summary>
    public static async Task AnnounceAsync(UdpClient socket, int port, CancellationToken stop)
    {
        var said = new JsonObject
        {
            ["schema"] = 1,
            ["lantern"] = "peer",
            ["uid"] = Uid,
            ["name"] = "Attic",
            ["port"] = port,
            ["tls"] = false,
            ["base"] = DemoLibrary.Base,
            ["slots"] = 2,
            ["servers"] = new JsonArray(DemoLibrary.Uid),
        }.ToJsonString();
        try
        {
            while (true)
            {
                var asked = await socket.ReceiveAsync(stop);
                if (JsonNode.Parse(asked.Buffer) is JsonObject document && (string?)document["lantern"] == "discover" && (bool?)document["peers"] == true)
                {
                    await socket.SendAsync(Encoding.UTF8.GetBytes(said), asked.RemoteEndPoint, stop);
                }
            }
        }
        catch (OperationCanceledException)
        {
            // The test is over.
        }
    }
}
