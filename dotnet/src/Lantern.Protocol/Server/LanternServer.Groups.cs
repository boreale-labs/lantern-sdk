// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// The routes of one account's groups (SPEC.md § 28): the caller's account's and no other's, administrators included
/// (L-28-8). Nothing here is in the account's activity, and no event tells of it.
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The most homebrews whose groups one device takes part in (L-28-10).</summary>
    private const int GroupHomebrews = 8;

    /// <summary>One request: 16 documents in base64, and room.</summary>
    private const int GroupBody = 512 * 1024;

    private const int GroupSealedText = (GroupRules.SealedLimit + 2) / 3 * 4;

    private readonly Serial _groupsLock = new();
    private IGroupStore? _groups;
    private volatile bool _groupsOn;
    private volatile bool _groupsNew;

    /// <summary>Whether a device that keeps nothing yet may take part (L-28-5): see <see cref="GroupOptions.TakesNew"/>. It may change while the server runs.</summary>
    public bool GroupsNew
    {
        get => _groupsNew;
        set => _groupsNew = value;
    }

    /// <summary>The owner's switch of one account's devices together: <see cref="SetGroupsOnAsync"/> changes it.</summary>
    public bool GroupsOn => _groupsOn;

    /// <summary>Turns one account's devices together on or off while the server runs. Off, everything they left is erased (L-28-12).</summary>
    public Task SetGroupsOnAsync(bool on, CancellationToken cancellationToken = default) => _groupsLock.RunAsync(async () =>
    {
        _groupsOn = on;
        if (!on && _groups is { } store)
        {
            await store.ClearAsync(cancellationToken).ConfigureAwait(false);
        }

        return 0;
    });

    private Task<int> EraseGroupsAsync(string user, string? homebrew = null, string? device = null) => _groupsLock.RunAsync(async () =>
    {
        if (_groups is { } store)
        {
            await store.EraseAsync(user, homebrew, device, CancellationToken.None).ConfigureAwait(false);
        }

        return 0;
    });

    // Erases what devices without an access left (L-28-12): a token revoked, expired or signed out. For one account at once,
    // or for all of them, once a minute at most.
    private async Task SweepGroupsAsync(string? user, CancellationToken ct)
    {
        if (_groups is not { } store || _gate is not { } gate || (user is null && !PurgeDue("groups")))
        {
            return;
        }

        IReadOnlyList<string> names = user is null ? await store.UsersAsync(ct).ConfigureAwait(false) : [user];
        foreach (var name in names)
        {
            await _groupsLock.RunAsync(async () =>
            {
                var devices = (await store.DocumentsAsync(name, ct).ConfigureAwait(false)).Select(d => d.Device).ToHashSet(StringComparer.Ordinal);
                if (devices.Count == 0)
                {
                    return 0;
                }

                // Read last: a device just paired is there
                var now = Now();
                foreach (var (_, device) in await gate.Auth.Tokens.ListAsync(ct).ConfigureAwait(false))
                {
                    if (device.Account == name && !(device.Expires is { } expires && now >= expires))
                    {
                        devices.Remove(device.Id);
                    }
                }

                foreach (var gone in devices)
                {
                    await store.EraseAsync(name, device: gone, cancellationToken: ct).ConfigureAwait(false);
                }

                return 0;
            }).ConfigureAwait(false);
        }
    }

    // L-28-2: a group is for a device whose token is bound to its key.
    private static (string Account, string Device) GroupDevice(Caller caller) => HasAKey(caller)
        ? (caller.Name!, caller.DeviceId!)
        : throw new ServerProblemException(403, "forbidden", "A group is for a device whose token is bound to its key.");

    private static string GroupHomebrew(string id) =>
        Vocabulary.IsHomebrewId(id) ? id : throw ServerProblemException.BadRequest("Not a homebrew's id (SPEC.md § 8.1).");

    private static ServerProblemException BadGroupDocuments() =>
        ServerProblemException.BadRequest("documents is 0 to 16 of {name, seq, sealed}, each name once (SPEC.md § 28).");

    private static ServerProblemException GroupTooLarge(string detail) => new(413, "too_large", detail);

    // One document sent. What is not sealed is refused, and never kept (L-28-9).
    private static (string Name, long Seq, string Sealed) GroupSent(JsonElement value)
    {
        if (value.ValueKind != JsonValueKind.Object
            || !value.TryGetProperty("name", out var named) || named.ValueKind != JsonValueKind.String || named.GetString() is not { } name || !GroupRules.IsName(name)
            || !value.TryGetProperty("seq", out var turn) || turn.ValueKind != JsonValueKind.Number || !turn.TryGetInt64(out var seq) || seq is < 1 or > GroupRules.SeqLimit
            || !value.TryGetProperty("sealed", out var given) || given.ValueKind != JsonValueKind.String || given.GetString() is not { } text)
        {
            throw BadGroupDocuments();
        }

        var tooLarge = Text.Format($"A sealed document is {GroupRules.SealedLimit} bytes at most (SPEC.md § 28).");
        if (text.Length > GroupSealedText)
        {
            throw GroupTooLarge(tooLarge);
        }

        if (!GroupRules.TryBase64(text, out var raw))
        {
            throw BadGroupDocuments();
        }

        if (raw.Length > GroupRules.SealedLimit)
        {
            throw GroupTooLarge(tooLarge);
        }

        return GroupRules.KeyIdOf(raw) is not null
            ? (name, seq, text)
            : throw ServerProblemException.BadRequest("A group's document begins with LTNGRP01 (SPEC.md § 28).");
    }

    private async Task<ServerReply> GroupExchangeAsync(ServerRequest request, Caller caller, string homebrew, CancellationToken ct)
    {
        var (user, device) = GroupDevice(caller);
        GroupHomebrew(homebrew);
        Query(request);
        var body = DocumentOf(request, GroupBody, new Dictionary<string, int>(Limits.StringCaps) { ["sealed"] = GroupBody });
        string? since = null;
        if (body.TryGetProperty("since", out var from) && from.ValueKind != JsonValueKind.Null)
        {
            since = from.ValueKind == JsonValueKind.String ? from.GetString() : throw ServerProblemException.BadRequest("since is a string (SPEC.md § 28).");
        }

        if (!body.TryGetProperty("documents", out var documents) || documents.ValueKind != JsonValueKind.Array || documents.GetArrayLength() > GroupRules.NamesLimit)
        {
            throw BadGroupDocuments();
        }

        var sent = documents.EnumerateArray().Select(GroupSent).ToList();
        if (sent.Select(d => d.Name).Distinct(StringComparer.Ordinal).Count() != sent.Count)
        {
            throw BadGroupDocuments();
        }

        await SweepGroupsAsync(user, ct).ConfigureAwait(false); // a token revoked or expired elsewhere (L-28-12)
        var answer = await _groupsLock.RunAsync(() => ExchangeAsync(user, device, homebrew, since, sent, ct)).ConfigureAwait(false);
        return JsonReply(request, 200, answer);
    }

    private async Task<JsonObject> ExchangeAsync(
        string user, string device, string homebrew, string? since, List<(string Name, long Seq, string Sealed)> sent, CancellationToken ct)
    {
        var store = _groups ?? throw NotOffered;
        if (!GroupsOn)
        {
            throw NotOffered; // turned off since the route was found
        }

        var count = await store.ChangeAsync(ct).ConfigureAwait(false);
        var after = since is not null && since.StartsWith("g_", StringComparison.Ordinal) ? since[2..] : string.Empty;

        // A `since` this server no longer knows gives everything, and no error.
        var seenUpTo = after.Length is > 0 and < 20 && after.All(char.IsAsciiDigit) && long.TryParse(after, CultureInfo.InvariantCulture, out var n) && n <= count ? n : 0;
        var kept = await store.DocumentsAsync(user, ct).ConfigureAwait(false);
        var mine = kept.Where(d => d.Homebrew == homebrew && d.Device == device).ToDictionary(d => d.Name, StringComparer.Ordinal);
        if (sent.Count > 0)
        {
            if (mine.Count == 0 && !GroupsNew) // L-28-5
            {
                throw new ServerProblemException(403, "forbidden", "This server takes no new device in a group (SPEC.md § 28).");
            }

            if (kept.Where(d => d.Device == device && d.Homebrew != homebrew).Select(d => d.Homebrew).Distinct(StringComparer.Ordinal).Count() >= GroupHomebrews)
            {
                throw GroupTooLarge(Text.Format($"A device takes part in {GroupHomebrews} homebrews' groups at most."));
            }

            if (mine.Keys.Union(sent.Select(d => d.Name), StringComparer.Ordinal).Count() > GroupRules.NamesLimit)
            {
                throw GroupTooLarge(Text.Format($"A device keeps {GroupRules.NamesLimit} names for one homebrew at most."));
            }
        }

        // One sent again, or older, is ignored, not refused (L-28-7).
        List<StoredGroupDocument> newer =
        [
            .. sent.Where(d => !mine.TryGetValue(d.Name, out var has) || d.Seq > has.Seq)
                .Select(d => new StoredGroupDocument(user, homebrew, device, d.Name, d.Seq, d.Sealed)),
        ];
        if (newer.Count > 0)
        {
            await store.KeepAsync(newer, ct).ConfigureAwait(false);
            kept = await store.DocumentsAsync(user, ct).ConfigureAwait(false);
        }

        var group = kept.Where(d => d.Homebrew == homebrew).ToList();
        var own = group.Where(d => d.Device == device).OrderBy(d => d.Name, StringComparer.Ordinal).ToList();
        var now = ServerTime.FormatRfc3339(Now())[..17] + "00Z";
        if (own.Count > 0 && await store.SeenAsync(device, ct).ConfigureAwait(false) != now)
        {
            await store.SawAsync(device, now, ct).ConfigureAwait(false);
        }

        var listed = new JsonArray(new JsonObject
        {
            ["device_id"] = device,
            ["current"] = true,
            ["documents"] = new JsonArray([.. own.Select(d => (JsonNode)new JsonObject { ["name"] = d.Name, ["seq"] = d.Seq })]),
        });
        foreach (var other in group.Select(d => d.Device).Where(d => d != device).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal))
        {
            var entry = new JsonObject { ["device_id"] = other, ["current"] = false };
            if (await store.SeenAsync(other, ct).ConfigureAwait(false) is { } at)
            {
                entry["seen"] = at;
            }

            entry["documents"] = new JsonArray([.. group.Where(d => d.Device == other && d.Change > seenUpTo).OrderBy(d => d.Name, StringComparer.Ordinal)
                .Select(d => (JsonNode)new JsonObject { ["name"] = d.Name, ["seq"] = d.Seq, ["sealed"] = d.Sealed })]);
            listed.Add((JsonNode)entry);
        }

        var change = await store.ChangeAsync(ct).ConfigureAwait(false);
        return new JsonObject { ["schema"] = Documents.Schema, ["since"] = Text.Format($"g_{change}"), ["devices"] = listed };
    }

    private async Task<ServerReply> GroupLeaveAsync(ServerRequest request, Caller caller, string homebrew, CancellationToken ct)
    {
        var (user, device) = GroupDevice(caller);
        GroupHomebrew(homebrew);
        Query(request);
        ct.ThrowIfCancellationRequested();
        await EraseGroupsAsync(user, homebrew, device).ConfigureAwait(false);
        return NoContent(request);
    }

    private async Task<ServerReply> GroupEraseAsync(ServerRequest request, Caller caller, string homebrew, CancellationToken ct)
    {
        var (user, _) = GroupDevice(caller);
        GroupHomebrew(homebrew);
        Query(request);
        ct.ThrowIfCancellationRequested();
        await EraseGroupsAsync(user, homebrew).ConfigureAwait(false);
        return NoContent(request);
    }
}
