// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>
/// Accounts' administration and invitations (SPEC.md § 5.5, § 5.7): the family <c>admin</c>, a small API for an admin app:
/// accounts, devices, pairings waiting and invitations, and the requests of every account (§ 11). Every route needs the
/// scope <c>admin</c>.
/// </summary>
public sealed partial class LanternServer
{
    /// <summary>How many symbols an invitation's code has: 80 bits at least (SPEC.md § 5.5).</summary>
    private const int InvitationSymbols = 16;

    /// <summary>An invitation lives 30 days at most.</summary>
    private const int InvitationDays = 30;

    /// <summary>How many invitations can be redeemed at once.</summary>
    private const int InvitationsLimit = 1000;

    private delegate void AddRoute(string family, string[] methods, Func<ServerRequest, Caller, IReadOnlyList<string>, CancellationToken, Task<ServerReply>> handler);

    /// <summary>An account's name: 1 to 64 letters, digits, <c>.</c>, <c>_</c> and <c>-</c> (SPEC.md § 5.7).</summary>
    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AccountNamePattern();

    private static ServerProblemException Conflict(string detail) => new(409, "conflict", detail);

    /// <summary>The scopes a document names: some of the specification's, each once, in its order.</summary>
    private static List<string> ScopesOf(IReadOnlyList<string> values, string what)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in values)
        {
            if (!Vocabulary.Scopes.Contains(value) || !seen.Add(value))
            {
                throw ServerProblemException.BadRequest(Text.Format($"{what} is a list of scopes, each once: {string.Join(", ", Vocabulary.Scopes)}."));
            }
        }

        return [.. Vocabulary.Scopes.Where(seen.Contains)];
    }

    private static void CapChecked(RatingCap? cap)
    {
        if (cap is not null && Ratings.CapProblem(cap) is { } why)
        {
            throw ServerProblemException.BadRequest(why + " (SPEC.md § 5.6).");
        }
    }

    /// <summary>The routes of the family <c>admin</c>, for a path of <c>admin/…</c>.</summary>
    private void AdminRoutes(IReadOnlyList<string> segments, AddRoute add)
    {
        var rest = segments.Skip(1).ToList();
        if (rest.Count == 1)
        {
            switch (rest[0])
            {
                case "users":
                    add("admin", ["GET", "HEAD", "POST"], (r, _, _, t) => AdminUsersAsync(r, t));
                    break;
                case "devices":
                    add("admin", Read, (r, _, _, t) => AdminDevicesAsync(r, t));
                    break;
                case "pairings":
                    add("admin", Read, (r, _, _, _) => AdminPairingsAsync(r));
                    break;
                case "invitations":
                    add("admin", ["GET", "HEAD", "POST"], (r, _, _, t) => AdminInvitationsAsync(r, t));
                    break;
                case "messages":
                    add("admin.messages", ["GET", "HEAD", "POST"], (r, c, _, t) => AdminMessagesAsync(r, c, t));
                    break;
                case "requests":
                    add("admin.requests", Read, (r, _, _, t) => AdminRequestsAsync(r, t));
                    break;
            }

            return;
        }

        if (rest is ["messages", "images", { Length: > 0 } sha256])
        {
            add("admin.messages.image", ["PUT"], (r, _, _, t) => AdminMessageImageAsync(r, sha256, t));
            return;
        }

        if (rest is ["messages", { Length: > 0 } message, "recipients"])
        {
            add("admin.messages", Read, (r, _, _, t) => AdminMessageRecipientsAsync(r, message, t));
            return;
        }

        if (rest.Count == 2 && rest[1].Length > 0)
        {
            var id = rest[1];
            switch (rest[0])
            {
                case "users":
                    add("admin", ["PATCH", "DELETE"], (r, c, _, t) => AdminUserAsync(r, c, id, t));
                    break;
                case "devices":
                    add("admin", ["DELETE"], (r, _, _, t) => AdminDeviceAsync(r, id, t));
                    break;
                case "pairings":
                    add("admin", ["POST"], (r, c, _, t) => AdminPairingAsync(r, c, id, t));
                    break;
                case "invitations":
                    add("admin", ["DELETE"], (r, _, _, t) => AdminInvitationAsync(r, id, t));
                    break;
                case "requests":
                    add("admin.requests", ["POST"], (r, _, _, t) => AdminRequestAsync(r, id, t));
                    break;
            }
        }
    }

    private static IAccountAdmin AdminOf(Gate gate) => gate.Auth.Admin ?? throw NotOffered;

    /// <summary>A page of a list of the administration (SPEC.md § 5.7, § 6.2): the items, <c>total</c> and <c>next</c>.</summary>
    private Page<T> AdminPage<T>(Dictionary<string, string> q, IReadOnlyList<T> items, Func<T, IReadOnlyList<object>> key, string scope)
    {
        var size = Listings.PageSize(q.GetValueOrDefault("page_size"), _size, _limit);
        return _cursors.Paginate(items, key, size, q.GetValueOrDefault("cursor"), scope);
    }

    private async Task<AdminUser> UserDocAsync(Gate gate, AccountInfo account, long? schema, CancellationToken ct)
    {
        var devices = (await gate.Auth.Tokens.ListAsync(ct).ConfigureAwait(false)).Count(e => e.Record.Account == account.Name);
        return new AdminUser
        {
            Schema = schema,
            Name = account.Name,
            State = account.FrozenAt(Now()) ? "frozen" : "active",
            Suspension = account.FrozenAt(Now()) ? AdminSuspensionDocument(account.Suspension ?? new KeptSuspension()) : null,
            Scopes = account.Scopes,
            Devices = devices,
            Created = account.Created is { } created ? ServerTime.FormatRfc3339(created) : null,
        };
    }

    private static Suspension AdminSuspensionDocument(KeptSuspension kept)
    {
        var said = SuspensionDocument("account", kept);
        return new Suspension
        {
            Of = said.Of,
            Reason = said.Reason,
            Language = said.Language,
            Until = said.Until,
            Extra = new Dictionary<string, JsonNode?> { ["messages"] = kept.Messages },
        };
    }

    /// <summary>The <c>suspension</c> an administrator gives with <c>state: frozen</c>; 400 on another form (L-5.11-3).</summary>
    private KeptSuspension SuspensionGiven(AdminUserUpdateSuspension given)
    {
        if (given.Reason is { } reason
            && (string.IsNullOrWhiteSpace(reason) || Encoding.UTF8.GetByteCount(reason) > ReasonSize || reason.Any(c => c != '\n' && char.IsControl(c))))
        {
            throw ServerProblemException.BadRequest(Text.Format($"reason is a text of 1 to {ReasonSize} bytes, a line feed its only control character."));
        }

        if (given.Language is { } language && (language.Length > 35 || !LanguageTagPattern().IsMatch(language)))
        {
            throw ServerProblemException.BadRequest("language is a language tag.");
        }

        long? until = null;
        if (given.Until is { } time)
        {
            until = UtcTimePattern().IsMatch(time) ? ServerTime.ParseRfc3339(time) : null;
            if (until is null || until <= Now())
            {
                throw ServerProblemException.BadRequest("until is a time to come, as 2026-12-07T00:00:00Z.");
            }
        }

        return new KeptSuspension { Reason = given.Reason, Language = given.Language, Until = until, Messages = given.Messages ?? true };
    }

    /// <summary>The longest reason of a suspension, in bytes of UTF-8 (SPEC.md § 5.11).</summary>
    private const int ReasonSize = 512;

    [GeneratedRegex(@"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\z", RegexOptions.CultureInvariant)]
    private static partial Regex UtcTimePattern();

    // Accounts.

    /// <summary><c>GET</c> and <c>POST &lt;base&gt;/v1/admin/users</c> (SPEC.md § 5.7).</summary>
    private async Task<ServerReply> AdminUsersAsync(ServerRequest request, CancellationToken ct)
    {
        var gate = PairingGate();
        var admin = AdminOf(gate);
        if (request.Method == "POST")
        {
            return await CreateUserAsync(request, gate, admin, ct).ConfigureAwait(false);
        }

        var q = Query(request);
        var docs = new List<AdminUser>();
        foreach (var u in await admin.UsersAsync(ct).ConfigureAwait(false))
        {
            docs.Add(await UserDocAsync(gate, u, null, ct).ConfigureAwait(false));
        }

        var page = AdminPage(q, docs, u => [u.Name], Listings.ScopeOf(new JsonArray("admin-users")));
        return JsonReply(request, 200, new AdminUsers { Schema = Documents.Schema, Items = page.Items, Total = page.Total, Next = page.Next }.ToJson());
    }

    private async Task<ServerReply> CreateUserAsync(ServerRequest request, Gate gate, IAccountAdmin admin, CancellationToken ct)
    {
        Query(request);
        var raw = DocumentOf(request);
        if (raw.TryGetProperty("password", out _))
        {
            throw ServerProblemException.BadRequest("An account made here has no password (SPEC.md § 5.7).");
        }

        var body = Model("An account is {schema, name, scopes, state?}.", () => AdminUserCreate.FromJson(raw));
        var state = body.State ?? "active";
        if (!AccountNamePattern().IsMatch(body.Name) || state is not ("active" or "frozen"))
        {
            throw ServerProblemException.BadRequest("name is 1 to 64 letters, digits, '.', '_' and '-'; state is active or frozen.");
        }

        var account = new AccountInfo(body.Name, ScopesOf(body.Scopes, "scopes")) { Frozen = state == "frozen", Created = Now() };
        try
        {
            await admin.CreateUserAsync(account, ct).ConfigureAwait(false);
        }
        catch (AdminException error) when (error.Failure == AdminFailure.Exists)
        {
            throw Conflict("An account of this name exists.");
        }

        return JsonReply(request, 201, (await UserDocAsync(gate, account, Documents.Schema, ct).ConfigureAwait(false)).ToJson());
    }

    /// <summary><c>PATCH</c> and <c>DELETE &lt;base&gt;/v1/admin/users/{name}</c> (SPEC.md § 5.7).</summary>
    private async Task<ServerReply> AdminUserAsync(ServerRequest request, Caller caller, string name, CancellationToken ct)
    {
        var gate = PairingGate();
        var admin = AdminOf(gate);
        if (request.Method == "DELETE")
        {
            return await DeleteUserRouteAsync(request, caller, gate, name, ct).ConfigureAwait(false);
        }

        Query(request);
        var raw = DocumentOf(request);
        var body = Model("A change is {schema, state?, scopes?, suspension?}.", () => AdminUserUpdate.FromJson(raw));
        if (body.State is null && body.Scopes is null)
        {
            throw ServerProblemException.BadRequest("Give state (active or frozen), scopes, or both.");
        }

        bool? frozen = body.State switch
        {
            null => null,
            "active" => false,
            "frozen" => true,
            _ => throw ServerProblemException.BadRequest("state is active or frozen."),
        };
        KeptSuspension? suspension = null;
        if (raw.TryGetProperty("suspension", out _))
        {
            if (frozen != true)
            {
                throw ServerProblemException.BadRequest("suspension comes with state: frozen (SPEC.md § 5.11).");
            }

            suspension = SuspensionGiven(body.Suspension ?? throw ServerProblemException.BadRequest("suspension is an object (SPEC.md § 5.11)."));
        }

        var narrowed = body.Scopes is { } given ? ScopesOf(given, "scopes") : null;
        var keeps = admin as IAccountSuspensions;
        if (keeps is null && suspension is not null && suspension != new KeptSuspension())
        {
            throw ServerProblemException.BadRequest("This server does not keep why an account is suspended.");
        }

        var changed = keeps is not null && suspension is not null
            ? await keeps.SuspendUserAsync(name, suspension, narrowed, ct).ConfigureAwait(false)
            : await admin.UpdateUserAsync(name, frozen, narrowed, ct).ConfigureAwait(false);
        var account = changed ?? throw ServerProblemException.NotFound("No such account.");
        _hub?.Wake(); // its streams and long polls look again at what it may read
        return JsonReply(request, 200, (await UserDocAsync(gate, account, Documents.Schema, ct).ConfigureAwait(false)).ToJson());
    }

    /// <summary>
    /// <c>DELETE &lt;base&gt;/v1/admin/users/{name}?confirm=&lt;name&gt;</c> (SPEC.md § 5.7): the account, its devices,
    /// invitations, pairings waiting, save backups, requests, activity, messages, sync data and events go at once (L-5.7-7).
    /// </summary>
    private async Task<ServerReply> DeleteUserRouteAsync(ServerRequest request, Caller caller, Gate gate, string name, CancellationToken ct)
    {
        var q = Query(request);
        if (await gate.Auth.Accounts.AccountAsync(name, ct).ConfigureAwait(false) is null)
        {
            throw ServerProblemException.NotFound("No such account.");
        }

        if (q.GetValueOrDefault("confirm") != name)
        {
            throw ServerProblemException.BadRequest("confirm repeats the account's name: ?confirm=<name> (SPEC.md § 5.7).");
        }

        if (caller.Name == name)
        {
            throw Conflict("An admin does not delete the account they use.");
        }

        await DeleteAccountAsync(name, ct).ConfigureAwait(false);
        return NoContent(request);
    }

    /// <summary>
    /// Deletes an account and what is kept for it (SPEC.md § 5.7, L-5.7-7): its devices, invitations, pairings approved
    /// and not yet collected, save backups, its apps' own backups (whatever their mode), requests, activity, messages,
    /// telemetry, sync data, what its devices left in groups, and events. For an application's own pages; the administration API's <c>DELETE</c> does the same after its checks.
    /// </summary>
    /// <exception cref="ServerProblemException">404 for an unknown account, 409 for one the store will not delete or when this server has no administration of accounts.</exception>
    public async Task DeleteAccountAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var gate = PairingGate();
        var admin = gate.Auth.Admin ?? throw Conflict("This server's accounts cannot be deleted here.");
        try
        {
            if (!await admin.DeleteUserAsync(name, cancellationToken).ConfigureAwait(false))
            {
                throw ServerProblemException.NotFound("No such account.");
            }
        }
        catch (AdminException error) when (error.Failure == AdminFailure.Kept)
        {
            throw Conflict("This account is defined by the server's configuration: it is not deleted here.");
        }

        // The account is gone: whoever asked may leave, what is kept of it is erased all the same. A request that had read
        // its token may still write for it.
        cancellationToken = CancellationToken.None;
        await _underway.SettleAsync().ConfigureAwait(false);

        // The invitations, the devices and the pairings of the account, at once.
        foreach (var i in (await admin.InvitationsAsync(cancellationToken).ConfigureAwait(false)).Where(i => i.User == name))
        {
            await admin.RevokeInvitationAsync(i.Id, cancellationToken).ConfigureAwait(false);
        }

        foreach (var (hash, record) in (await gate.Auth.Tokens.ListAsync(cancellationToken).ConfigureAwait(false)).Where(e => e.Record.Account == name))
        {
            await gate.Auth.Tokens.RevokeAsync(hash, cancellationToken).ConfigureAwait(false);
        }

        await RevokePairingTokensOfAsync(name, cancellationToken).ConfigureAwait(false);
        await ForgetSavesAsync(name, cancellationToken).ConfigureAwait(false);
        await ForgetAppBackupsAsync(name, cancellationToken).ConfigureAwait(false);
        await ForgetRequestsAsync(name, cancellationToken).ConfigureAwait(false);
        await ForgetSyncAsync(name, cancellationToken).ConfigureAwait(false);
        await ForgetMessagesAsync(name, cancellationToken).ConfigureAwait(false);
        await ForgetOfflineAsync(name, cancellationToken).ConfigureAwait(false);
        await EraseGroupsAsync(name).ConfigureAwait(false);
        if (_activity is { } activity)
        {
            await activity.ForgetAsync(name, cancellationToken).ConfigureAwait(false);
        }

        if (_telemetry is { } telemetry)
        {
            await telemetry.ForgetAsync(name, cancellationToken).ConfigureAwait(false);
        }

        _hub?.Forget(name); // its streams end now
    }

    /// <summary>
    /// Refuses the pairings approved for <paramref name="account"/> that no device has collected yet, and revokes their tokens,
    /// which a store that ties the devices to their account has already let go.
    /// </summary>
    private async Task RevokePairingTokensOfAsync(string account, CancellationToken ct)
    {
        if (_gate is not { } gate)
        {
            return;
        }

        var tokens = new List<string>();
        lock (gate.Table)
        {
            foreach (var entry in gate.Table.Entries.Values)
            {
                if (entry.Phase is Approved approved && approved.Account == account)
                {
                    tokens.Add(approved.Token);
                    entry.Phase = Refused.Instance;
                }
            }
        }

        foreach (var token in tokens)
        {
            await gate.Auth.Tokens.RevokeAsync(TokenStore.Hash(token), ct).ConfigureAwait(false);
        }
    }

    // Devices.

    /// <summary><c>GET &lt;base&gt;/v1/admin/devices?user=</c>.</summary>
    private async Task<ServerReply> AdminDevicesAsync(ServerRequest request, CancellationToken ct)
    {
        var gate = PairingGate();
        var q = Query(request);
        var user = q.GetValueOrDefault("user");
        if (user is not null && !AccountNamePattern().IsMatch(user))
        {
            throw ServerProblemException.BadRequest("user is an account's name.");
        }

        var docs = (await gate.Auth.Tokens.ListAsync(ct).ConfigureAwait(false))
            .Where(e => user is null || e.Record.Account == user)
            .Select(e => new AdminDevice
            {
                Id = e.Record.Id,
                User = e.Record.Account,
                Device = e.Record.Device,
                Scopes = e.Record.Scopes,
                Created = ServerTime.FormatRfc3339(e.Record.Created),
                Expires = e.Record.Expires is { } x ? ServerTime.FormatRfc3339(x) : null,
                Bound = e.Record.Key is not null,
                Key = e.Record.Key is { } k ? Signatures.ShortKeyFingerprint(k) : null,
                RatingCap = e.Record.RatingCap,
                Invitation = e.Record.Invitation,
                App = e.Record.App,
                LastUsed = e.Record.LastUsed is { } used ? ServerTime.FormatRfc3339(used) : null,
            })
            .ToList();
        var page = AdminPage(q, docs, d => [d.User, d.Created, d.Id], Listings.ScopeOf(new JsonArray("admin-devices", user)));
        return JsonReply(request, 200, new AdminDevices { Schema = Documents.Schema, Items = page.Items, Total = page.Total, Next = page.Next }.ToJson());
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/admin/devices/{id}</c>: the device's token stops working at once (L-5.7-3).</summary>
    private async Task<ServerReply> AdminDeviceAsync(ServerRequest request, string id, CancellationToken ct)
    {
        Query(request);
        return await RevokeDeviceAsync(id, ct).ConfigureAwait(false) ? NoContent(request) : throw ServerProblemException.NotFound("No such device.");
    }

    // Pairings.

    /// <summary><c>GET &lt;base&gt;/v1/admin/pairings</c>: the pairings waiting for approval.</summary>
    private Task<ServerReply> AdminPairingsAsync(ServerRequest request)
    {
        var q = Query(request);
        var docs = PendingPairings()
            .Select(p => new AdminPairing
            {
                Id = p.Id,
                Code = p.Code,
                Device = p.Device,
                Scopes = p.Scopes,
                Key = p.KeyFingerprint,
                Created = ServerTime.FormatRfc3339(p.Created),
                Expires = ServerTime.FormatRfc3339(p.Expires),
                App = p.App,
                Agreed = p.Agreed.Count > 0 ? p.Agreed : null,
                AgreedServices = p.AgreedServices.Count > 0 ? p.AgreedServices : null,
            })
            .ToList();
        var page = AdminPage(q, docs, p => [p.Created ?? string.Empty, p.Id], Listings.ScopeOf(new JsonArray("admin-pairings")));
        return Task.FromResult(JsonReply(request, 200, new AdminPairings { Schema = Documents.Schema, Items = page.Items, Total = page.Total, Next = page.Next }.ToJson()));
    }

    /// <summary><c>POST &lt;base&gt;/v1/admin/pairings/{id}</c>: approve or refuse (SPEC.md § 5.7, L-5.7-4).</summary>
    private async Task<ServerReply> AdminPairingAsync(ServerRequest request, Caller caller, string id, CancellationToken ct)
    {
        var gate = PairingGate();
        Query(request);
        var raw = DocumentOf(request);
        var body = Model("A decision is {schema, decision, user?, scopes?, rating_cap?}.", () => AdminPairingDecision.FromJson(raw));
        var waiting = ServerProblemException.NotFound("No such pairing waiting: approved, refused or expired.");
        switch (body.Decision)
        {
            case "refuse":
                return RefusePairing(id) ? NoContent(request) : throw waiting;
            case "approve":
                var name = body.User ?? caller.Name ?? string.Empty;
                if (await gate.Auth.Accounts.AccountAsync(name, ct).ConfigureAwait(false) is null)
                {
                    throw ServerProblemException.BadRequest(Text.Format($"No account named {Text.Clip(name, 64)}."));
                }

                var scopes = body.Scopes is { } given ? ScopesOf(given, "scopes") : null;
                CapChecked(body.RatingCap);
                try
                {
                    await ApprovePairingAsync(id, name, scopes, body.RatingCap, ct).ConfigureAwait(false);
                }
                catch (ServerProblemException problem) when (problem.Status == 404 && problem.Detail.Contains("pairing", StringComparison.Ordinal))
                {
                    throw waiting;
                }

                return NoContent(request);
            default:
                throw ServerProblemException.BadRequest("decision is approve or refuse.");
        }
    }

    // Invitations.

    private static Invitation InvitationDoc(ServerRequest request, Gate gate, AccountInvitation invitation, long? schema)
    {
        var link = Origin(request) + gate.Auth.PairPath + "?invitation=" + invitation.Code;
        if (gate.Auth.Spki is { } spki)
        {
            link += "&spki=" + spki.ToLowerInvariant();
        }

        return new Invitation
        {
            Schema = schema,
            Id = invitation.Id,
            Code = invitation.Code,
            Link = link,
            User = invitation.User,
            Scopes = invitation.Scopes,
            Expires = ServerTime.FormatRfc3339(invitation.Expires),
            Devices = invitation.Devices,
            Used = invitation.Used,
            RatingCap = invitation.RatingCap,
            Note = invitation.Note,
            Created = ServerTime.FormatRfc3339(invitation.Created),
        };
    }

    /// <summary><c>GET</c> and <c>POST &lt;base&gt;/v1/admin/invitations</c>.</summary>
    private async Task<ServerReply> AdminInvitationsAsync(ServerRequest request, CancellationToken ct)
    {
        var gate = PairingGate();
        var admin = AdminOf(gate);
        if (request.Method == "POST")
        {
            return await CreateInvitationAsync(request, gate, admin, ct).ConfigureAwait(false);
        }

        var q = Query(request);
        var now = Now();
        var docs = (await admin.InvitationsAsync(ct).ConfigureAwait(false))
            .Where(i => i.Redeemable(now))
            .Select(i => InvitationDoc(request, gate, i, null))
            .ToList();
        var page = AdminPage(q, docs, i => [i.Created ?? string.Empty, i.Id], Listings.ScopeOf(new JsonArray("admin-invitations")));
        return JsonReply(request, 200, new Invitations { Schema = Documents.Schema, Items = page.Items, Total = page.Total, Next = page.Next }.ToJson());
    }

    private async Task<ServerReply> CreateInvitationAsync(ServerRequest request, Gate gate, IAccountAdmin admin, CancellationToken ct)
    {
        Query(request);
        var raw = DocumentOf(request);
        var body = Model(
            "An invitation is {schema, user, scopes, expires, devices, rating_cap?, note?}.", () => InvitationCreate.FromJson(raw));
        var account = await gate.Auth.Accounts.AccountAsync(body.User, ct).ConfigureAwait(false)
            ?? throw ServerProblemException.BadRequest("user is the account the devices join, which exists.");
        var scopes = ScopesOf(body.Scopes, "scopes");
        if (scopes.Count == 0 || scopes.Exists(s => !account.Scopes.Contains(s)))
        {
            throw ServerProblemException.BadRequest("scopes are some of the account's own (SPEC.md § 5.5).");
        }

        var now = Now();
        var expires = ServerTime.ParseRfc3339(body.Expires);
        if (expires is not { } until || until <= now || until > now + (InvitationDays * 86400L))
        {
            throw ServerProblemException.BadRequest("expires is an RFC 3339 time in the next 30 days (SPEC.md § 5.5).");
        }

        if (body.Devices is < 1 or > 100)
        {
            throw ServerProblemException.BadRequest("devices is how many devices may redeem it, 1 to 100.");
        }

        var note = body.Note;
        if (note is not null && (Text.Printable(note, Limits.MaxNote) != note || note.Contains('\n', StringComparison.Ordinal)))
        {
            throw ServerProblemException.BadRequest("note: 120 bytes at most, without control characters.");
        }

        CapChecked(body.RatingCap);
        var open = await admin.InvitationsAsync(ct).ConfigureAwait(false);
        if (open.Count(i => i.Redeemable(now)) >= InvitationsLimit)
        {
            throw ServerProblemException.SlowDown(3600, "At most 1000 invitations at once.");
        }

        string code;
        do
        {
            code = string.Concat(Random(gate.Auth.Entropy, InvitationSymbols).Select(b => Vocabulary.CodeAlphabet[b & 31]));
        }
        while (open.Any(i => PairingText.Typed(i.Code) == code));

        var made = new AccountInvitation
        {
            Id = "i_" + Signatures.ToBase64Url(Random(gate.Auth.Entropy, 9)),
            Code = PairingText.Shown(code),
            User = account.Name,
            Scopes = scopes,
            Expires = until,
            Devices = (int)body.Devices,
            RatingCap = body.RatingCap,
            Note = note,
            Created = now,
        };
        await admin.CreateInvitationAsync(made, ct).ConfigureAwait(false);
        return JsonReply(request, 201, InvitationDoc(request, gate, made, Documents.Schema).ToJson());
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/admin/invitations/{id}</c>: its code gives 410.</summary>
    private async Task<ServerReply> AdminInvitationAsync(ServerRequest request, string id, CancellationToken ct)
    {
        var gate = PairingGate();
        var admin = AdminOf(gate);
        Query(request);
        return await admin.RevokeInvitationAsync(id, ct).ConfigureAwait(false)
            ? NoContent(request)
            : throw ServerProblemException.NotFound("No such invitation.");
    }
}
