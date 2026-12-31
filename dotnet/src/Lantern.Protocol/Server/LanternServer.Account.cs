// SPDX-License-Identifier: MIT

using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// One's own account and what its devices did (SPEC.md § 5.8), which every server with accounts offers, and the
/// server's icon (§ 4.2).
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>The scopes of the routes that ask for none: any device of an account that works, and any device at all.</summary>
    private const string AnyDevice = "@device";

    private const string EvenFrozen = "@frozen";

    /// <summary>A server keeps activity 90 days at most (SPEC.md § 5.8).</summary>
    private const int ActivityDaysLimit = 90;

    private const int DownloadWindow = 86400;

    /// <summary>The files whose app or homebrew is remembered.</summary>
    private const int FilesNamed = 1024;

    private readonly ServerAbout? _about;
    private readonly LibraryFile? _icon;
    private readonly ServerIcon? _iconDocument;
    private readonly string? _iconName;
    private readonly IActivityStore? _activity;
    private readonly int _activityDays;
    private readonly Lock _usedLock = new();
    private readonly HashSet<string> _used = new(StringComparer.Ordinal); // the devices whose last_used is this minute already
    private readonly Dictionary<string, long> _purged = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Deed> _deeds = new(StringComparer.Ordinal);
    private long _usedMinute = -1;

    /// <summary>The app or the homebrew a file is of.</summary>
    private sealed record Deed(string Platform, string? TitleId, string? Homebrew, string? Name);

    internal static ServerProblemException UnknownToken() =>
        ServerProblemException.Unauthorized("Unknown, revoked or expired token.", invalidToken: true);

    private static string DeviceNameOf(string value)
    {
        var name = value.Trim();
        return System.Text.Encoding.UTF8.GetByteCount(value) <= Limits.MaxName && !value.Any(char.IsControl) && ServerAbout.LineOk(name, Limits.MaxName)
            ? name
            : throw ServerProblemException.BadRequest("device is the device's name, 512 bytes at most, without control characters.");
    }

    /// <summary>What a client says of itself (SPEC.md § 5.2), or 400.</summary>
    private static ClientApp? ClientAppOf(ClientApp? app)
    {
        if (app is null)
        {
            return null;
        }

        return ServerAbout.LineOk(app.Name, Limits.MaxName) && ServerAbout.LineOk(app.Version, Limits.MaxName)
            ? new ClientApp { Name = app.Name.Trim(), Version = app.Version.Trim() }
            : throw ServerProblemException.BadRequest("app is {name, version}, two texts of 512 bytes at most, without control characters.");
    }

    /// <summary>Notes when the device's token last came, to the minute (L-5.8-4): written once a minute at most.</summary>
    private async Task DeviceUsedAsync(Caller caller, CancellationToken ct)
    {
        if (_gate is not { } gate || caller.DeviceId is not { } id)
        {
            return;
        }

        var minute = Now() / 60 * 60;
        lock (_usedLock)
        {
            if (_usedMinute != minute)
            {
                _usedMinute = minute;
                _used.Clear();
            }

            if (!_used.Add(id))
            {
                return;
            }
        }

        await gate.Auth.Tokens.UsedAsync(id, minute, ct).ConfigureAwait(false);
    }

    /// <summary>Whether to erase what is old in <paramref name="what"/>: once a minute at most.</summary>
    private bool PurgeDue(string what)
    {
        lock (_usedLock)
        {
            var now = Now();
            if (_purged.TryGetValue(what, out var last) && now >= last && now - last < 60)
            {
                return false;
            }

            _purged[what] = now;
            return true;
        }
    }

    // What an account's devices did.

    /// <summary>
    /// Keeps an item of an account's activity (SPEC.md § 5.8); a download already noted within a day for this device and
    /// title is the same one, however many requests it takes (L-5.8-11). Nothing without
    /// <see cref="ServerOptions.Activity"/>. The server notes what goes through it: this is for what an application does
    /// beside it.
    /// </summary>
    public async Task NoteActivityAsync(
        string user,
        string deviceId,
        string device,
        string kind,
        string? platform = null,
        string? titleId = null,
        string? homebrew = null,
        string? name = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (_activity is not { } store || _gate is not { } gate)
        {
            return;
        }

        using var work = _underway.Begin();
        if (await gate.Auth.Accounts.AccountAsync(user, cancellationToken).ConfigureAwait(false) is null)
        {
            return; // nothing is kept for an account deleted meanwhile (L-5.7-7)
        }

        await PurgeActivityAsync(store, cancellationToken).ConfigureAwait(false);
        var now = Now();
        var item = new StoredActivity("a_" + Signatures.ToBase64Url(Random(gate.Auth.Entropy, 9)), user, kind, now, device, deviceId)
        {
            Platform = platform,
            TitleId = titleId,
            Homebrew = homebrew,
            Name = name,
        };
        await store.AddAsync(item, now - DownloadWindow, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>An account's activity, the newest first, within <see cref="ServerOptions.ActivityDays"/> (L-5.8-12).</summary>
    public async Task<IReadOnlyList<StoredActivity>> ActivityOfAsync(string user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (_activity is not { } store)
        {
            return [];
        }

        await PurgeActivityAsync(store, cancellationToken).ConfigureAwait(false);
        return await store.ActivityAsync(user, Now() - (_activityDays * 86400L), cancellationToken).ConfigureAwait(false);
    }

    private async Task PurgeActivityAsync(IActivityStore store, CancellationToken ct)
    {
        if (PurgeDue("activity"))
        {
            await store.PurgeAsync(Now() - (_activityDays * 86400L), ct).ConfigureAwait(false);
        }
    }

    /// <summary>Notes something that is already done: a store that fails is told to <see cref="ServerOptions.OnError"/>, and undoes nothing.</summary>
    private async Task NotedAsync(string user, string deviceId, string device, string kind, Func<Task<Deed?>>? of = null)
    {
        if (_activity is null)
        {
            return;
        }

        try
        {
            var deed = of is null ? null : await of().ConfigureAwait(false);
            if (of is not null && deed is null)
            {
                return;
            }

            await NoteActivityAsync(user, deviceId, device, kind, deed?.Platform, deed?.TitleId, deed?.Homebrew, deed?.Name).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // What was done stays done
        catch (Exception error)
#pragma warning restore CA1031
        {
            Failed(new ServerRequest("ACTIVITY", Base + "/v1/account/activity"), error);
        }
    }

    private Task NotedAsync(Caller caller, string kind, Func<Task<Deed?>> of) =>
        caller is { Name: { } user, DeviceId: { } id } ? NotedAsync(user, id, caller.Device ?? "?", kind, of) : Task.CompletedTask;

    private Task NotedAsync(Caller caller, string kind, string platform, string titleId) => NotedAsync(
        caller,
        kind,
        async () => new Deed(platform, titleId, null, await TitleNameAsync(platform, titleId, CancellationToken.None).ConfigureAwait(false)));

    /// <summary>
    /// A device read a file of an app or of a homebrew: what it is is looked up once per file, whose id never names
    /// another.
    /// </summary>
    private Task NoteDownloadAsync(Caller caller, string file) => NotedAsync(caller, "download", async () =>
    {
        lock (_usedLock)
        {
            if (_deeds.TryGetValue(file, out var known))
            {
                return known;
            }
        }

        var found = await WhatIsAsync(file).ConfigureAwait(false);
        if (found is not null)
        {
            lock (_usedLock)
            {
                if (_deeds.Count >= FilesNamed)
                {
                    _deeds.Clear();
                }

                _deeds[file] = found;
            }
        }

        return found;
    });

    private async Task<Deed?> WhatIsAsync(string file)
    {
        var tail = "/files/" + file;
        var apps = await AllAppsAsync(CancellationToken.None).ConfigureAwait(false);
        if (apps.Find(a => a.File.EndsWith(tail, StringComparison.Ordinal)) is { } app)
        {
            return new Deed(app.Platform, app.TitleId, null, await TitleNameAsync(app.Platform, app.TitleId, CancellationToken.None).ConfigureAwait(false));
        }

        if (!_library.Offers("homebrew"))
        {
            return null;
        }

        var entry = (await _library.HomebrewAsync([], CancellationToken.None).ConfigureAwait(false))
            .FirstOrDefault(e => HomebrewRules.PackagesOf(e).Any(p => p.File.EndsWith(tail, StringComparison.Ordinal)));
        return entry is null ? null : new Deed(entry.Platform, null, entry.Id, entry.Name);
    }

    private async Task<Homebrew?> HomebrewNamedAsync(string platform, string id, CancellationToken ct) =>
        _library.Offers("homebrew")
            ? (await _library.HomebrewAsync([], ct).ConfigureAwait(false)).FirstOrDefault(e => e.Platform == platform && e.Id == id)
            : null;

    /// <summary>
    /// Revokes a device's token, at once: its next request gets 401 and its streams end (L-5.8-6). Its account's activity
    /// says so, and the telemetry it sent goes (L-5.10-33). For an application's own pages too; <c>false</c> when there is no
    /// such device.
    /// </summary>
    public async Task<bool> RevokeDeviceAsync(string id, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        var gate = PairingGate();
        TokenRecord? revoked = null;
        foreach (var (hash, record) in (await gate.Auth.Tokens.ListAsync(cancellationToken).ConfigureAwait(false)).Where(e => e.Record.Id == id))
        {
            if (await gate.Auth.Tokens.RevokeAsync(hash, cancellationToken).ConfigureAwait(false))
            {
                revoked = record;
            }
        }

        if (revoked is null)
        {
            return false;
        }

        await NotedAsync(revoked.Account, revoked.Id, revoked.Device, "signed_out").ConfigureAwait(false);
        _hub?.Wake();
        if (_telemetry is { } telemetry)
        {
            await telemetry.DeviceGoneAsync(revoked.Account, revoked.Id).ConfigureAwait(false);
        }

        await EraseGroupsAsync(revoked.Account, device: revoked.Id).ConfigureAwait(false);

        return true;
    }

    // The routes.

    /// <summary>
    /// <c>GET &lt;base&gt;/v1/server/icon/{name}</c> (SPEC.md § 4.2, L-4.2-14): the server's icon, for whoever reaches it.
    /// Its address holds its SHA-256, and never changes.
    /// </summary>
    private ServerReply IconRoute(ServerRequest request, string name)
    {
        if (request.Method is not ("GET" or "HEAD"))
        {
            throw ServerProblemException.MethodNotAllowed(Read);
        }

        if (_icon is not { } icon || name != _iconName)
        {
            throw ServerProblemException.NotFound("No such image.");
        }

        ServerReply reply;
        if (ETagMatches(request.Headers["If-None-Match"] ?? string.Empty, icon.ETag))
        {
            reply = new ServerReply(304, new Headers().Set("ETag", icon.ETag));
        }
        else
        {
            reply = ServeFile(request, icon);
            reply.Headers.Remove("Vary"); // the same for every caller
        }

        reply.Headers.Set("Cache-Control", "public, max-age=31536000, immutable");
        return reply;
    }

    /// <summary>The caller's account, the device it calls from, and its account's devices, as they are now.</summary>
    private static async Task<(AccountInfo Account, TokenRecord Device, List<TokenRecord> Devices)> MeAsync(Gate gate, Caller caller, CancellationToken ct)
    {
        var account = await gate.Auth.Accounts.AccountAsync(Owner(caller), ct).ConfigureAwait(false) ?? throw UnknownToken();
        var devices = (await gate.Auth.Tokens.ListAsync(ct).ConfigureAwait(false)).Select(e => e.Record).Where(r => r.Account == account.Name).ToList();
        return (account, devices.Find(d => d.Id == caller.DeviceId) ?? throw UnknownToken(), devices);
    }

    /// <summary>A device of the caller's account, for its user: no key, no address (L-5.8-4).</summary>
    private static AccountDevice OwnDevice(Caller caller, AccountInfo account, TokenRecord device, long? schema = null) => new()
    {
        Schema = schema,
        Id = device.Id,
        Device = device.Device,
        Current = device.Id == caller.DeviceId ? true : null,
        App = device.App,
        Scopes = [.. device.Scopes.Where(account.Scopes.Contains)],
        Bound = device.Key is not null,
        Created = ServerTime.FormatRfc3339(device.Created),
        LastUsed = device.LastUsed is { } used ? ServerTime.FormatRfc3339(used) : null,
        Expires = device.Expires is { } expires ? ServerTime.FormatRfc3339(expires) : null,
        RatingCap = Ratings.StricterCap(device.RatingCap, account.RatingCap),
    };

    private bool May(Caller caller, string family) => Offered(family) && (family is not ("offline" or "groups") || HasAKey(caller)) && Allows(caller, ScopeOfFamily(family));

    /// <summary><c>GET &lt;base&gt;/v1/account</c>: the account and the calling device; only the counts of what the token may list (L-5.8-2).</summary>
    private async Task<ServerReply> AccountRouteAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        var (account, device, devices) = await MeAsync(PairingGate(), caller, ct).ConfigureAwait(false);
        var reads = May(caller, "account.read");
        var counts = May(caller, "messages") ? await MessageTotalsAsync(account.Name, ct).ConfigureAwait(false) : null;
        return JsonReply(request, 200, new AccountDetails
        {
            Schema = Documents.Schema,
            Name = account.Name,
            State = caller.Word,
            Created = account.Created is { } created ? ServerTime.FormatRfc3339(created) : null,
            Scopes = reads ? [.. Vocabulary.Scopes.Where(account.Scopes.Contains)] : null,
            Device = OwnDevice(caller, account, device),
            Views = counts?.Views,
            Totals = new AccountTotals
            {
                Devices = reads ? devices.Count : null,
                Saves = May(caller, "saves") ? (await SavesOf().Store.SavesAsync(account.Name, ct).ConfigureAwait(false)).Count : null,
                Requests = May(caller, "requests") ? (await RequestsOf().RequestsAsync(account.Name, ct).ConfigureAwait(false)).Count : null,
                Messages = counts?.Seen,
                Unread = counts?.Unread,
                UnreadQuiet = counts?.UnreadQuiet,
                AppBackups = May(caller, "app_backups") ? (await AppBackupsKeptAsync(account.Name, null, null, ct).ConfigureAwait(false)).Count : null,
                Telemetry = await MayAsync(caller, "telemetry", ct).ConfigureAwait(false)
                    ? (await TelemetryOf().EntriesAsync(account.Name, cancellationToken: ct).ConfigureAwait(false)).Count
                    : null,
            },
        }.ToJson());
    }

    /// <summary><c>GET &lt;base&gt;/v1/account/devices</c>: the last paired first.</summary>
    private async Task<ServerReply> AccountDevicesAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var q = Query(request);
        var (account, _, devices) = await MeAsync(PairingGate(), caller, ct).ConfigureAwait(false);
        var page = AdminPage(q, devices, d => [-d.Created, d.Id], Listings.ScopeOf(new JsonArray("account-devices", account.Name)));
        return JsonReply(request, 200, new AccountDevices
        {
            Schema = Documents.Schema,
            Items = [.. page.Items.Select(d => OwnDevice(caller, account, d))],
            Total = page.Total,
            Next = page.Next,
        }.ToJson());
    }

    /// <summary><c>PATCH &lt;base&gt;/v1/account/devices/current</c>: the device's new name, its client's version, or both.</summary>
    private async Task<ServerReply> AccountDeviceUpdateAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        var raw = DocumentOf(request);
        var body = Model("A change is {schema, device?, app?}.", () => AccountDeviceUpdate.FromJson(raw));
        var name = body.Device is null ? null : DeviceNameOf(body.Device);
        var app = ClientAppOf(body.App);
        if (name is null && app is null)
        {
            throw ServerProblemException.BadRequest("Give device (the device's new name), app, or both.");
        }

        var gate = PairingGate();
        var (account, device, _) = await MeAsync(gate, caller, ct).ConfigureAwait(false);
        var changed = await gate.Auth.Tokens.UpdateAsync(device.Id, name, app, ct).ConfigureAwait(false) ?? throw UnknownToken();
        return JsonReply(request, 200, OwnDevice(caller, account, changed, Documents.Schema).ToJson());
    }

    /// <summary>
    /// <c>DELETE &lt;base&gt;/v1/account/devices/current</c>: revokes the caller's own token (L-5.8-6), a frozen account's
    /// too (L-5.8-7); nothing else goes.
    /// </summary>
    private async Task<ServerReply> SignOutAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        // A suspended device leaves its key behind, so that pairing again does not lift the suspension (L-5.11-11).
        var gate = PairingGate();
        if (Holds(gate.Auth) is { } holds)
        {
            foreach (var (_, device) in (await gate.Auth.Tokens.ListAsync(ct).ConfigureAwait(false)).Where(e => e.Record.Id == caller.DeviceId && e.Record.SuspendedAt(Now())))
            {
                await holds.HoldAsync(device, ct).ConfigureAwait(false);
            }
        }

        await RevokeDeviceAsync(caller.DeviceId ?? string.Empty, ct).ConfigureAwait(false);
        return NoContent(request);
    }

    /// <summary><c>GET</c> and <c>DELETE &lt;base&gt;/v1/account/activity</c>, within the token's rating cap (L-5.8-13).</summary>
    private async Task<ServerReply> AccountActivityAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var user = Owner(caller);
        var q = Query(request);
        if (request.Method == "DELETE")
        {
            if (_activity is { } store)
            {
                await store.ForgetAsync(user, ct).ConfigureAwait(false);
            }

            return NoContent(request);
        }

        var found = await ActivityOfAsync(user, ct).ConfigureAwait(false);
        if (caller.RatingCap is not null)
        {
            var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
            var rated = new Dictionary<(string, string), IReadOnlyList<Rating>?>();
            if (_library.Offers("homebrew"))
            {
                foreach (var e in await _library.HomebrewAsync([], ct).ConfigureAwait(false))
                {
                    rated[(e.Platform, e.Id)] = e.Ratings;
                }
            }

            found =
            [
                .. found.Where(i =>
                    !(i.TitleId is { } title && hider.Hides(i.Platform ?? string.Empty, title))
                    && !(i.Homebrew is { } id && hider.HidesRated(rated.GetValueOrDefault((i.Platform ?? string.Empty, id))))),
            ];
        }

        var page = AdminPage(q, found, i => [-i.Seq], Listings.ScopeOf(new JsonArray("account-activity", user)));
        return JsonReply(request, 200, new AccountActivity
        {
            Schema = Documents.Schema,
            Items = [.. page.Items.Select(i => i.Document())],
            Total = page.Total,
            Next = page.Next,
        }.ToJson());
    }
}
