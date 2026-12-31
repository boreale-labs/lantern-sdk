// SPDX-License-Identifier: MIT

using System.Text;

namespace Lantern;

public sealed partial class LanternClient
{
    private static readonly string[] KnownActivity = ["download", "save", "request", "signed_in", "signed_out"];

    /// <summary>A device's name (SPEC.md § 5.2, L-5.8-5): not blank, 512 bytes at most, no control character.</summary>
    private static void CheckDevice(string device)
    {
        if (string.IsNullOrWhiteSpace(device) || Encoding.UTF8.GetByteCount(device) > Limits.MaxName || device.Any(char.IsControl))
        {
            throw new DocumentException("device", "device is the device's name, 512 bytes at most, without control characters");
        }
    }

    // One's own account (SPEC.md § 5.8).

    /// <summary>
    /// The account this device is of, and the device itself (SPEC.md § 5.8): for any token that works, with the counts
    /// and the scopes its scopes let it read.
    /// </summary>
    public Task<AccountDetails> AccountAsync(CancellationToken cancellationToken = default) =>
        GetAsync(new Call("account", "/account"), AccountDetails.FromJson, cancellationToken);

    /// <summary>
    /// Says whether the account agrees to tell which messages it saw (<see cref="AccountDetails.Views"/>, <c>false</c> at
    /// first). Ask its user as for telemetry, naming it, and take no other agreement for it (L-5.9-54, L-5.9-55);
    /// <c>false</c> erases what the server kept.
    /// </summary>
    /// <exception cref="ProblemException">403 for <c>true</c> on a server without <c>limits.message_views</c>.</exception>
    public Task<AccountDetails> ShareViewsAsync(bool share, CancellationToken cancellationToken = default)
    {
        var body = new AccountUpdate { Schema = Documents.Schema, Views = share }.ToJson();
        return GetAsync(new Call("account", "/account") { Method = "PATCH", Body = Json(body), JsonBody = true }, AccountDetails.FromJson, cancellationToken);
    }

    /// <summary>The account's devices, the last paired first; <c>current</c> is true on this one alone (scope <c>account</c>).</summary>
    public Task<AccountDevices> AccountDevicesAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("devices", "/account/devices", list ?? new AdminList()), AccountDevices.FromJson, cancellationToken);

    /// <summary>Every device of the account, page by page, as they come.</summary>
    public IAsyncEnumerable<AccountDevice> AllAccountDevicesAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<AccountDevices, AccountDevice>("devices", list ?? new AdminList(), (l, c) => AccountDevicesAsync(l, c), p => (p.Items, p.Next), cancellationToken);

    /// <summary>
    /// Renames this device (<paramref name="device"/>), says which app it runs now (<paramref name="app"/>), or both; its
    /// token stays.
    /// </summary>
    /// <exception cref="DocumentException">Neither is given, or the name is not one (L-5.8-5).</exception>
    public Task<AccountDevice> UpdateCurrentDeviceAsync(string? device = null, ClientApp? app = null, CancellationToken cancellationToken = default)
    {
        if (device is null && app is null)
        {
            throw new DocumentException("device", "give the device's new name, the app, or both");
        }

        if (device is not null)
        {
            CheckDevice(device);
        }

        var body = new AccountDeviceUpdate { Schema = Documents.Schema, Device = device, App = app }.ToJson();
        return GetAsync(new Call("device", "/account/devices/current") { Method = "PATCH", Body = Json(body), JsonBody = true }, AccountDevice.FromJson, cancellationToken);
    }

    /// <summary>
    /// Signs this device out: asks the server to revoke its token, then forgets the token and the key here, whatever the
    /// answer and even without one (L-5.8-8). The server is asked whatever <c>features.account</c> says. <c>true</c> when
    /// no access is left on the server; <c>false</c> when it may still exist: tell the user, and where to remove it
    /// (L-5.8-9). Erase the <see cref="ServerRecord"/> too, with <see cref="IServerStore.ForgetAsync"/>, which keeps the device
    /// key for the next pairing with this server (SPEC.md § 5.4): the store is the application's own.
    /// </summary>
    public async Task<bool> SignOutAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            if (_waiting.Holds("account") is not null)
            {
                await HandshakeAsync(cancellationToken).ConfigureAwait(false); // the user asks: the server is looked at again
            }

            await AdminDeleteAsync("sign-out", "/account/devices/current", null, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (ProblemException error) when (error.Status == 401 && error.Kind == ProblemKind.Unauthorized)
        {
            // The token was already dead. A 401 about the signature (a wrong clock) says nothing of the token
            return true;
        }
        catch (LanternException)
        {
            return false;
        }
        finally
        {
            SetToken(null);
        }
    }

    /// <summary>
    /// What the account's devices did, the newest first, for <c>limits.activity_days</c> days (scope <c>account</c>). Skip
    /// an item whose <c>kind</c> is not known (L-5.8-10); <see cref="AllAccountActivityAsync"/> does.
    /// </summary>
    public Task<AccountActivity> AccountActivityAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        GetAsync(AdminCall("activity", "/account/activity", list ?? new AdminList()), AccountActivity.FromJson, cancellationToken);

    /// <summary>Every item of the activity of a kind this library knows (L-5.8-10), page by page, as they come.</summary>
    public IAsyncEnumerable<ActivityItem> AllAccountActivityAsync(AdminList? list = null, CancellationToken cancellationToken = default) =>
        AdminPages<AccountActivity, ActivityItem>(
            "activity",
            list ?? new AdminList(),
            (l, c) => AccountActivityAsync(l, c),
            p => ([.. p.Items.Where(i => KnownActivity.Contains(i.Kind))], p.Next),
            cancellationToken);

    /// <summary>Erases the account's activity, of every device, at once.</summary>
    public Task EraseActivityAsync(CancellationToken cancellationToken = default) =>
        AdminDeleteAsync("activity", "/account/activity", null, cancellationToken);

    // The server's icon (SPEC.md § 4.2).

    /// <summary>
    /// The server's icon (SPEC.md § 4.2, <c>about.icon</c>), checked before anything decodes it: its size, its SHA-256, a
    /// PNG or a JPEG that is not animated and is as said (L-4.2-13, L-4.2-15). <c>null</c> when the server has none, or
    /// one that fails: show something of your own, and no error. Asked without a token, on the server's origin alone. It
    /// proves nothing of who the server is: never show it as a sign of trust (L-4.2-16).
    /// </summary>
    public async Task<byte[]?> ServerIconAsync(CancellationToken cancellationToken = default)
    {
        var icon = (Hello ?? await HandshakeAsync(cancellationToken).ConfigureAwait(false)).About?.Icon;
        if (icon is null || !ServerIcons.Readable(icon))
        {
            return null;
        }

        return await PictureAsync("icon", icon.Url, icon.Type, icon.Size, anonymous: true, d => ServerIcons.Check(icon, d) == IconProblem.None, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>The bytes of an image of this server, from its origin alone, no redirect followed; <c>null</c> when anything of it is not as said.</summary>
    private async Task<byte[]?> PictureAsync(
        string what, string address, string type, long size, bool anonymous, Func<byte[], bool> ok, CancellationToken cancellationToken)
    {
        try
        {
            var url = OnOriginUrl(address, what);
            var call = new Call(what, string.Empty) { Url = url, Anonymous = anonymous };
            call.Headers.Add(("Accept", type));
            using var response = await Transport.SendAsync(Prepare(call, url), _options.Timeout, cancellationToken).ConfigureAwait(false);
            if (response.Status != 200)
            {
                return null;
            }

            var data = await Bodies.ReadAsync(response.Body, (int)size, what, cancellationToken).ConfigureAwait(false);
            return ok(data) ? data : null;
        }
        catch (LanternException)
        {
            return null;
        }
    }
}
