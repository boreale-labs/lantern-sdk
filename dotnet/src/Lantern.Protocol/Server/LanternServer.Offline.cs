// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern.Server;

// What a server signs for when it is away (SPEC.md § 27), and what it keeps to take it back.
public sealed partial class LanternServer
{
    /// <summary>
    /// The settings of the permits, which may change while the server runs; <c>Off</c> without <see cref="ServerOptions.Offline"/>.
    /// The permits given already stay good until they end: a shorter lifetime is for the next ones.
    /// </summary>
    /// <exception cref="DocumentException">Set to a lifetime that is not 3600 to 2592000 seconds, or on a server without <see cref="ServerOptions.Offline"/>.</exception>
    public OfflineSettings OfflineSettings
    {
        get => _permits?.Settings ?? new OfflineSettings { Off = true };
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            var permits = _permits ?? throw new DocumentException("offline", "this server signs no permit");
            value.Check();
            permits.Settings = value;
        }
    }

    private static readonly IReadOnlySet<string> NoFile = new HashSet<string>();

    /// <summary>The 403 of a caller whose token no key binds (L-27-1).</summary>
    private static ServerProblemException NeedsAKey =>
        new(403, "forbidden", "Permits are for a paired device whose token is bound to a key.");

    private Permits PermitsOf() => _permits ?? throw NotOffered;

    private static bool HasAKey(Caller caller) => caller is { Name: not null, DeviceId: not null, Key: not null };

    // A caller that may have a permit (L-27-1).
    private static (string Account, string Device, byte[] Key) HoldingOf(Caller caller) =>
        HasAKey(caller) ? (caller.Name!, caller.DeviceId!, caller.Key!) : throw NeedsAKey;

    private sealed class Rights(Permits permits, IReadOnlySet<string> held, IReadOnlySet<string> away, List<App> apps, IReadOnlyList<Homebrew> homebrew) : IRights
    {
        private readonly Dictionary<(string? Platform, string Cap), Readable> _found = [];

        // The devices that may have a permit, by their ids: their keyid, and the name of their cap.
        internal Dictionary<string, (string Key, string Cap)> Callers { get; } = [];

        // What each cap hides, by its name.
        internal Dictionary<string, Hider> Hiders { get; } = [];

        public IReadOnlySet<string> Held => held;

        public IReadOnlySet<string> Away => away;

        public Readable? Of(string device, string key, string? platform)
        {
            if (!Callers.TryGetValue(device, out var caller) || caller.Key != key)
            {
                return null;
            }

            if (!_found.TryGetValue((platform, caller.Cap), out var readable))
            {
                var hider = Hiders[caller.Cap];
                var every = apps.Where(a => (platform is null || a.Platform == platform) && !hider.Hides(a.Platform, a.TitleId)).Select(a => a.Sha256).ToHashSet();
                foreach (var entry in homebrew.Where(e => (platform is null || e.Platform == platform) && !hider.HidesHomebrew(e)))
                {
                    every.UnionWith(HomebrewRules.PackagesOf(entry).Select(p => p.Sha256));
                }

                readable = permits.ReadableOf(every);
                _found[(platform, caller.Cap)] = readable;
            }

            return readable;
        }
    }

    // What each of these devices may read at this moment, each answer worked out once.
    private async Task<Rights> RightsAsync(Permits permits, HashSet<string> devices, CancellationToken ct)
    {
        var away = permits.Away is { } missing ? (await missing(ct).ConfigureAwait(false)).ToHashSet() : NoFile;
        var apps = await AllAppsAsync(ct).ConfigureAwait(false);
        var homebrew = _library.Offers("homebrew") ? await _library.HomebrewAsync([], ct).ConfigureAwait(false) : [];
        var held = apps.Select(a => a.Sha256).Concat(homebrew.SelectMany(HomebrewRules.PackagesOf).Select(p => p.Sha256)).ToHashSet();
        var rights = new Rights(permits, held, away, apps, homebrew);
        var auth = PairingGate().Auth;
        var now = Now();
        var accounts = new Dictionary<string, AccountInfo?>();
        foreach (var (_, record) in await auth.Tokens.ListAsync(ct).ConfigureAwait(false))
        {
            if (record.Key is not { } key || record.SuspendedAt(now) || record.Expires <= now || !devices.Contains(record.Id))
            {
                continue;
            }

            if (!accounts.TryGetValue(record.Account, out var account))
            {
                account = await auth.Accounts.AccountAsync(record.Account, ct).ConfigureAwait(false);
                accounts[record.Account] = account;
            }

            if (account is null || account.FrozenAt(now) || !record.Scopes.Contains("library") || !account.Scopes.Contains("library"))
            {
                continue;
            }

            var cap = Ratings.StricterCap(record.RatingCap, account.RatingCap);
            var name = cap?.ToJson().ToJsonString() ?? string.Empty;
            if (!rights.Hiders.ContainsKey(name))
            {
                rights.Hiders[name] = await HiderAsync(cap, ct).ConfigureAwait(false);
            }

            rights.Callers[record.Id] = (Signatures.KeyId(key), name);
        }

        return rights;
    }

    // One change of the store, for the caller `device`, with what each device may read. That is read just before it, once the
    // permits to judge are known: one that another request, or another process, adds meanwhile is not judged by it, since it may
    // be of a device paired since. It is at the next request.
    private async Task ChangeOfflineAsync(string device, Action<Permits, IOfflineState, Rights> work, CancellationToken ct)
    {
        var permits = PermitsOf();
        var devices = new HashSet<string> { device };
        var last = 0L;
        await permits.Store.ChangeAsync(
            state =>
            {
                foreach (var permit in state.Permits())
                {
                    last = Math.Max(last, permit.Id);
                    devices.Add(permit.Device);
                }
            },
            ct).ConfigureAwait(false);
        var rights = await RightsAsync(permits, devices, ct).ConfigureAwait(false);
        await permits.Store.ChangeAsync(
            state =>
            {
                permits.Sweep(state, rights, last, Now());
                work(permits, state, rights);
            },
            ct).ConfigureAwait(false);
    }

    // A permit for this caller, and what it states. It fails when the server could not take it back, its lists of what was
    // withdrawn being full.
    private async Task<(string Permit, PermitPayload Says)> PermitForAsync(Caller caller, string? platform, CancellationToken ct)
    {
        var (user, device, bound) = HoldingOf(caller);
        var lifetime = OfflineSettings.Lifetime;
        var key = Signatures.KeyId(bound);
        var fresh = "a_" + Signatures.ToBase64Url(Random(PairingGate().Auth.Entropy, 16));
        (string, PermitPayload)? made = null;
        await ChangeOfflineAsync(
            device,
            (permits, state, rights) =>
            {
                var now = Now();
                var allowed = rights.Of(device, key, platform) ?? permits.ReadableOf(NoFile);
                var (exp, followed, first) = (now, 0, long.MaxValue);
                foreach (var permit in state.Permits().Where(p => p.Device == device && p.Platform == platform))
                {
                    // The new one stands for those whose list it holds; it is followed until the last of them ends.
                    if (permit.Root != allowed.Root && !state.Files(permit.Root).All(allowed.Lists))
                    {
                        followed++;
                        first = Math.Min(first, permit.Iat);
                        continue;
                    }

                    exp = Math.Max(exp, permit.Exp);
                    state.DropPermit(permit);
                }

                if (followed >= Permits.Followed)
                {
                    Permits.Withdraw(state, now, new() { [key] = first }, []);
                }

                var withdrawn = state.Withdrawn();
                if (withdrawn.Keys.Keys.Concat(state.Permits().Select(p => p.Key)).Append(key).Distinct().Count() > OfflineRules.WithdrawnLimit)
                {
                    throw ServerProblemException.Unavailable("Too many devices have a permit; try again later.");
                }

                // Later than what ended others, of this device or of these files (L-27.3-3).
                var iat = now;
                if (withdrawn.Keys.TryGetValue(key, out var ended))
                {
                    iat = Math.Max(iat, ended + 1);
                }

                foreach (var (_, at) in withdrawn.Files.Where(f => allowed.Lists(f.Key)))
                {
                    iat = Math.Max(iat, at + 1);
                }

                var says = new PermitPayload(state.Account(user, fresh), allowed.Files.Count, iat + lifetime, iat, bound, allowed.Root, Uid);
                if (allowed.Files.Count > 0)
                {
                    // One that lists nothing opens nothing.
                    state.Add(new StoredPermit(0, device, platform, key, iat, Math.Max(exp, says.Exp), allowed.Root), allowed.Files);
                }

                made = (OfflineRules.SignPermit(permits.Key, says), says);
            },
            ct).ConfigureAwait(false);
        return made ?? throw new InvalidOperationException("the store did not run the change it was given");
    }

    // The `mirrors` of a permit's answer: those the application names that a client may ask (L-27.1-5), one at a private address
    // for a caller of a private network alone (L-19.7-4), 8 at most. A mirror is a hint: what fails here costs no permit.
    private async Task<IReadOnlyList<OfflineMirror>?> OfflineMirrorsAsync(ServerRequest request, Caller caller, string? platform, CancellationToken ct)
    {
        if (_permits?.Mirrors is not { } namer)
        {
            return null;
        }

        var address = AddressOf(request);
        IReadOnlyList<OfflineMirror> named;
        try
        {
            named = await namer(new OfflineQuery(platform, address, caller.Name!, caller.DeviceId!), ct).ConfigureAwait(false);
        }
        catch (Exception error) when (error is not OperationCanceledException || !ct.IsCancellationRequested)
#pragma warning disable CA1031 // the application's function: whatever it throws
        {
            _onError?.Invoke(request, error);
            return null;
        }
#pragma warning restore CA1031

        // A proxy's address says nothing of who is behind it.
        var near = address is not null && !request.RemoteShared && PeerRules.PlainHttpToPeer(address);
        var kept = new List<OfflineMirror>();
        foreach (var one in named)
        {
            if (OfflineRules.Usable(one) is not { } mirror)
            {
                _onError?.Invoke(request, new DocumentException("mirrors", Text.Format($"\"{Text.Clip(one.Url, 200)}\": a mirror whose address or spki is not one is not named")));
                continue;
            }

            if (near || !PeerRules.PlainHttpToPeer(Origins.OriginOf(mirror.Url).Host))
            {
                kept.Add(mirror);
            }

            if (kept.Count == PeerRules.MirrorsLimit)
            {
                break;
            }
        }

        return kept.Count == 0 ? null : kept;
    }

    private static ServerReply Cached(ServerReply reply, string how)
    {
        reply.Headers.Set("Cache-Control", how);
        return reply;
    }

    /// <summary><c>GET &lt;base&gt;/v1/offline</c> (SPEC.md § 27.1): a permit.</summary>
    private async Task<ServerReply> OfflineAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var platform = PlatformOf(request, Query(request), required: false);
        var (permit, says) = await PermitForAsync(caller, platform, ct).ConfigureAwait(false);
        var reply = JsonReply(request, 200, new Offline
        {
            Schema = Documents.Schema,
            Permit = permit,
            Expires = ServerTime.FormatRfc3339(says.Exp),
            Files = new OfflineList { Url = Base + "/v1/offline/files/" + says.Root, Count = says.Count },
            Mirrors = await OfflineMirrorsAsync(request, caller, platform, ct).ConfigureAwait(false),
        }.ToJson());
        reply.Headers.Remove("ETag");
        return Cached(reply, "no-store"); // of the moment, and of one device (L-27.1-6)
    }

    /// <summary>
    /// <c>GET &lt;base&gt;/v1/offline/files/{root}</c> (SPEC.md § 27.2): the list that a permit made now for this caller has, for
    /// this platform or for one that it asked a permit for (L-27.2-1).
    /// </summary>
    private async Task<ServerReply> OfflineFilesAsync(ServerRequest request, Caller caller, string root, CancellationToken ct)
    {
        var platform = PlatformOf(request, Query(request), required: false);
        var (_, device, bound) = HoldingOf(caller);
        var key = Signatures.KeyId(bound);
        IReadOnlyList<string>? files = null;
        if (Vocabulary.IsLowerSha256(root))
        {
            await ChangeOfflineAsync(
                device,
                (_, state, rights) => files = state.Permits().Where(p => p.Device == device).Select(p => p.Platform).Prepend(platform)
                    .Select(p => rights.Of(device, key, p)).FirstOrDefault(r => r?.Root == root)?.Files,
                ct).ConfigureAwait(false);
        }

        if (files is null)
        {
            throw ServerProblemException.NotFound("Not the list that a permit of this device would have now: ask for a new one.");
        }

        // Its address names it (L-14-5).
        return Cached(JsonReply(request, 200, new OfflineFiles { Schema = Documents.Schema, Files = files }.ToJson()), "private, max-age=31536000, immutable");
    }

    /// <summary><c>GET &lt;base&gt;/v1/offline/withdrawn</c> (SPEC.md § 27.3): what was withdrawn, signed.</summary>
    private async Task<ServerReply> OfflineWithdrawnAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        var permits = PermitsOf();
        JsonObject? known = null;
        Withdrawn? changed = null;
        await ChangeOfflineAsync(
            HoldingOf(caller).Device,
            (_, state, _) =>
            {
                lock (permits)
                {
                    known = permits.Signed is { } signed && signed.Iat == state.WithdrawnAt() ? signed.Document : null;
                }

                changed = known is null ? state.Withdrawn() : null;
            },
            ct).ConfigureAwait(false);
        if (changed is not null)
        {
            known = OfflineRules.SignWithdrawn(permits.Key, Uid, changed);
            lock (permits)
            {
                permits.Signed = (changed.Iat, known);
            }
        }

        return JsonReply(request, 200, known!);
    }

    /// <summary><c>PUT &lt;base&gt;/v1/offline/card</c> (SPEC.md § 27.5): the card of a console that shares.</summary>
    private async Task<ServerReply> OfflineCardAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var permits = PermitsOf();
        var settings = OfflineSettings;
        if (!settings.Peers)
        {
            throw new ServerProblemException(403, "forbidden", "This server does not let consoles give files."); // L-27.5-1
        }

        Query(request);
        var body = DocumentOf(request);
        var (peer, spki) = (OfflineRules.Word(body, "peer"), OfflineRules.Word(body, "spki"));
        if (peer is null || !UidForm.IsMatch(peer) || spki is null || !Vocabulary.IsLowerSha256(spki))
        {
            throw ServerProblemException.BadRequest("peer is a UUID in lower case, version 4 or 7, and spki 64 lower-case hex digits.");
        }

        var device = HoldingOf(caller).Device;
        var now = Now();
        var exp = now + settings.Lifetime;
        await permits.Store.ChangeAsync(
            state =>
            {
                var cards = state.Cards().Where(c => c.Exp >= now).ToList();
                var held = cards.Find(c => c.Peer == peer);
                if ((held is not null && held.Device != device) || cards.Count(c => c.Peer != peer && c.Device == device) >= Permits.CardsKept)
                {
                    // L-27.5-2, without a word of whose it is (L-27.5-4)
                    throw Conflict("Another device has a card for this peer, or this one has too many.");
                }

                state.KeepCard(new StoredCard(peer, device, Math.Max(exp, held?.Exp ?? 0)));
            },
            ct).ConfigureAwait(false);
        var reply = JsonReply(request, 200, new OfflineCard
        {
            Schema = Documents.Schema,
            Card = OfflineRules.SignCard(permits.Key, new CardPayload(exp, now, peer, spki, Uid)),
            Expires = ServerTime.FormatRfc3339(exp),
        }.ToJson());
        reply.Headers.Remove("ETag");
        return Cached(reply, "no-store");
    }

    /// <summary><c>DELETE &lt;base&gt;/v1/offline/card</c>: the console shares no more (L-27.5-3).</summary>
    private async Task<ServerReply> OfflineCardDropAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        Query(request);
        var device = HoldingOf(caller).Device;
        await PermitsOf().Store.ChangeAsync(
            state =>
            {
                foreach (var card in state.Cards().Where(c => c.Device == device))
                {
                    state.DropCard(card.Peer);
                }
            },
            ct).ConfigureAwait(false);
        return NoContent(request);
    }

    /// <summary>
    /// Forgets a deleted account: another of the same name gets another value. Its permits are withdrawn at the next request of
    /// the family, with its devices.
    /// </summary>
    private async Task ForgetOfflineAsync(string user, CancellationToken ct)
    {
        if (_permits is { } permits)
        {
            await permits.Store.ChangeAsync(state => state.ForgetAccount(user), ct).ConfigureAwait(false);
        }
    }
}
