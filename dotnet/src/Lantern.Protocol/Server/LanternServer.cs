// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern.Server;

/// <summary>Who calls, as the request says.</summary>
public enum CallerState
{
    /// <summary>No token.</summary>
    Anonymous,

    /// <summary>A token of an account that works.</summary>
    Active,

    /// <summary>A token of a frozen account.</summary>
    Frozen,
}

/// <summary>Who calls and what they may do.</summary>
public sealed record Caller(CallerState State, IReadOnlyList<string> Scopes)
{
    /// <summary>The account's name, when there is a token.</summary>
    public string? Name { get; init; }

    /// <summary>Whether the token is bound to a device key.</summary>
    public bool Bound { get; init; }

    /// <summary>The 32 bytes of the key the token is bound to, when it is.</summary>
    internal byte[]? Key { get; init; }

    /// <summary>The cap on what is rated.</summary>
    public RatingCap? RatingCap { get; init; }

    /// <summary>Why the access is suspended, with <see cref="CallerState.Frozen"/> (SPEC.md § 5.11): the account's, or else the device's.</summary>
    public KeptSuspension? Suspension { get; init; }

    /// <summary>With <see cref="CallerState.Frozen"/>, what is suspended: <c>account</c> or <c>device</c>.</summary>
    public string? SuspensionOf { get; init; }

    /// <summary>The device's name, when there is a token.</summary>
    public string? Device { get; init; }

    /// <summary>The device's id, when there is a token.</summary>
    public string? DeviceId { get; init; }

    /// <summary>When the device was paired, Unix seconds, when there is a token: it is held to what its server requires by it (SPEC.md § 5.10).</summary>
    public long? Paired { get; init; }

    /// <summary>The word the handshake says for <see cref="State"/>.</summary>
    public string Word => State switch
    {
        CallerState.Anonymous => "anonymous",
        CallerState.Active => "active",
        _ => "frozen",
    };
}

/// <summary>
/// A library served over Lantern (SPEC.md): a <see cref="LanternServer"/> answers a <see cref="ServerRequest"/> with
/// a <see cref="ServerReply"/>, over a <see cref="LanternLibrary"/> the application implements.
/// </summary>
/// <remarks>
/// The server listens to nothing itself: whatever listens (the ASP.NET Core adapter, <c>Lantern.Server.AspNetCore</c>,
/// or a few lines over any HTTP server) hands it requests. This version serves the family <c>library</c> (the
/// handshake, the apps, what a device is missing, the files with ranges and their digest). Without
/// <see cref="ServerOptions.Auth"/> it serves them to everyone, the scope <c>library</c> for each, and refuses a
/// request that carries a token with 401, as § 4.2 says of a token the server does not know. With it, it knows
/// accounts and tokens, pairs devices (SPEC.md § 5.2), takes the invitations of an administration (§ 5.5) and checks
/// the signed requests of the tokens bound to a device key (§ 5.4). TLS is the application's (SPEC.md § 2): the
/// server does not check that a plain request comes from a loopback address, whatever listens does.
/// </remarks>
public sealed partial class LanternServer
{
    /// <summary>A request body above this many bytes is a 413 here, well within SPEC.md § 13's 32 MiB.</summary>
    public const int BodyLimit = 3 << 20;

    /// <summary>The path of the handshake at the root of an origin (SPEC.md § 4.2).</summary>
    public const string WellKnown = "/.well-known/lantern";

    private const int DocumentLimit = 1 << 20;
    private const int HstsMin = 15552000;

    private static readonly Regex UidForm = UidPattern();

    private readonly LanternLibrary _library;
    private readonly string _name;
    private readonly (string Name, string? Version)? _software;
    private readonly ServerText? _motd;
    private readonly string _language;
    private readonly int _limit;
    private readonly int _size;
    private readonly string[]? _fixed;
    private readonly Cursors _cursors;
    private readonly HashSet<string> _origins;
    private readonly bool _hsts;
    private readonly int _hstsAge;
    private readonly ErrorHook? _onError;
    private readonly SourceNamer? _sources;
    private readonly Permits? _permits;
    private readonly Pacer? _pace;
    private readonly Func<long> _clock;
    private readonly Sealer _forms;
    private readonly Gate? _gate;
    private readonly SaveOptions? _saves;
    private readonly AppBackupOptions? _appBackups;
    private readonly IRequestStore? _requests;
    private readonly ISyncStore? _sync;
    private readonly int _syncItems;
    private readonly Serial _syncLock = new();
    private readonly SigningKey? _grantKey;
    private readonly int _grantLifetime;
    private readonly EventHub? _hub;
    private readonly EventOptions? _eventOptions;
    private readonly Dictionary<string, int> _openStreams = new(StringComparer.Ordinal);
    private readonly Serial _savesLock = new();
    private readonly Serial _appBackupsLock = new();
    private readonly Serial _requestsLock = new();
    private readonly Serial _cheatsLock = new();
    private readonly int _bodyMax;

    /// <summary>A server over <paramref name="library"/>.</summary>
    /// <exception cref="DocumentException">An option is not what SPEC.md allows: a <c>uid</c> that is not a random UUID, a <c>base</c> that is not a path, a page limit beyond 1000, a platform or an origin that is not one.</exception>
    public LanternServer(LanternLibrary library, ServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(library);
        ArgumentNullException.ThrowIfNull(options);
        if (!UidForm.IsMatch(options.Uid))
        {
            throw new DocumentException(
                "uid", "a random UUID of version 4 or 7 in lower case (SPEC.md § 4.2), never one from a hardware address");
        }

        if (options.Name.Length == 0)
        {
            throw new DocumentException("name", "a server needs a name");
        }

        if (!options.Base.StartsWith('/') || options.Base.EndsWith('/'))
        {
            throw new DocumentException("base", "a path such as /api/lantern");
        }

        if (options.PageLimit < 1 || options.PageLimit > Limits.MaxPageItems)
        {
            throw new DocumentException("page_limit", Text.Format($"1 to {Limits.MaxPageItems} (SPEC.md § 13)"));
        }

        if (options.DefaultPageSize < 1)
        {
            throw new DocumentException("default_page_size", "a positive integer");
        }

        if (options.HstsMaxAge < HstsMin)
        {
            throw new DocumentException("hsts_max_age", "15552000 seconds (six months) or more (SPEC.md § 2, L-2-11)");
        }

        if (options.Auth is { } auth && ValidAuth(auth) is { } bad)
        {
            throw new DocumentException(bad.Name, bad.Detail);
        }

        if (options.Events?.Problem is { } eventsProblem)
        {
            throw new DocumentException(eventsProblem.Name, eventsProblem.Rule);
        }

        if (options.Peers is { } peers)
        {
            if (peers.Lifetime is < 1 or > PeerRules.GrantLifetimeLimit)
            {
                throw new DocumentException("peers.lifetime", "a grant lives 900 seconds at most (SPEC.md § 19.3)");
            }

            if (peers.Seed is { Length: not 32 })
            {
                throw new DocumentException("peers.seed", "a 32-byte seed");
            }
        }

        if (options.Offline is { } signed)
        {
            signed.Settings.Check();
            if (options.Auth is null || options.Peers is null)
            {
                throw new DocumentException("offline", "permits are for paired devices, and signed by the grant key: give auth and peers");
            }
        }

        if (options.SyncItems is < 1 or > 100000)
        {
            throw new DocumentException("sync_items", "1 to 100000 (SPEC.md § 13)");
        }

        if (options.Auth is null
            && (options.Saves is not null || options.AppBackups is not null || options.Requests is not null || options.Sync is not null || options.Activity is not null || options.Messages is not null || options.Telemetry is not null || options.Groups is not null))
        {
            throw new DocumentException("auth", "backups, the apps' own ones, requests, sync, activity, messages, telemetry and groups belong to accounts: give auth");
        }

        if (options.ActivityDays is < 0 or > ActivityDaysLimit)
        {
            throw new DocumentException("activity_days", Text.Format($"0 to {ActivityDaysLimit} days (SPEC.md § 5.8)"));
        }

        if (options.MessageLimits.Problem is { } messagesProblem)
        {
            throw new DocumentException(messagesProblem.Name, messagesProblem.Rule);
        }

        if (options.MessageParts is { } parts)
        {
            if (parts.Problem is { } partsProblem)
            {
                throw new DocumentException(partsProblem.Name, partsProblem.Rule);
            }

            if (options.Messages is null)
            {
                throw new DocumentException("message_parts", "they are parts of messages: give messages");
            }
        }

        if (options.About?.Problem is { } aboutProblem)
        {
            throw new DocumentException(aboutProblem.Name, aboutProblem.Rule + " (SPEC.md § 4.2)");
        }

        _bodyMax = BodyLimit;
        if (options.Saves is { } saves)
        {
            if (saves.Limits.Problem is { } problem)
            {
                throw new DocumentException(problem.Name, problem.Detail);
            }

            _bodyMax = Math.Max(saves.Limits.Body, BodyLimit);
            if (saves.Limits.Chunk > _bodyMax)
            {
                throw new DocumentException("saves.limits.chunk", Text.Format($"at most {_bodyMax} bytes: a chunk is a request body"));
            }
        }

        if (options.AppBackups is { } apps)
        {
            CheckAsked(apps.Parts);
            if (apps.Limits.Problem is { } problem)
            {
                throw new DocumentException(problem.Name, problem.Detail);
            }

            _bodyMax = Math.Max(_bodyMax, apps.Limits.Size);
        }

        if (options.Telemetry is not null)
        {
            _bodyMax = Math.Max(_bodyMax, TelemetrySettings.Most); // a document has its own limit, which its owner may change
        }
        else if (options.TelemetrySettings is not null)
        {
            throw new DocumentException("telemetry", "the settings of telemetry need a store: give telemetry");
        }

        if (options.RankingTitles.Keys.FirstOrDefault(k => !TelemetryRules.Rankings.Contains(k)) is { } unknown)
        {
            throw new DocumentException("ranking_titles", Text.Format($"\"{unknown}\" is not one of {string.Join(", ", TelemetryRules.Rankings)}"));
        }

        if (options.Secret is { Length: 0 })
        {
            throw new DocumentException("secret", "no secret for the cursors");
        }

        if (options.CursorLifetime < 1)
        {
            throw new DocumentException("cursor_lifetime", "a lifetime above zero");
        }

        if (options.Platforms is { } platforms)
        {
            foreach (var p in platforms.Where(p => !Vocabulary.IsPlatform(p)))
            {
                throw new DocumentException("platforms", Text.Format($"\"{p}\" is not a platform's name"));
            }

            _fixed = [.. platforms.Distinct().Order(StringComparer.Ordinal)];
        }

        _origins = [];
        foreach (var origin in options.CorsOrigins)
        {
            if (origin != "*" && !OriginForm.IsMatch(origin))
            {
                throw new DocumentException("cors_origins", Text.Format($"\"{origin}\" is not an origin (https://app.example.org) or *"));
            }

            _origins.Add(origin);
        }

        var secret = options.Secret;
        if (secret is null)
        {
            secret = new byte[32];
            options.Entropy(secret);
        }

        _library = library;
        Uid = options.Uid;
        _name = Text.Clip(options.Name, Limits.MaxName);
        Base = options.Base;
        _software = options.SoftwareName.Length == 0
            ? null
            : (options.SoftwareName, options.SoftwareVersion.Length == 0 ? null : options.SoftwareVersion);
        _motd = options.Motd is { IsEmpty: false } ? options.Motd : null;
        _language = options.Language;
        _about = options.About;
        if (_about?.IconDocument(string.Empty) is { } icon)
        {
            _iconName = icon.Sha256 + (icon.Type == "image/png" ? ".png" : ".jpg");
            _iconDocument = _about.IconDocument(Base + "/v1/server/icon/" + _iconName);
            _icon = LibraryFile.FromBytes(_about.Icon, icon.Type);
        }

        // Without a store, or with 0 days, no activity is kept
        _activity = options.ActivityDays == 0 ? null : options.Activity;
        _activityDays = options.Activity is null ? 0 : options.ActivityDays;
        _messages = options.Messages;
        _messageLimits = options.MessageLimits;
        _messageParts = options.MessageParts ?? MessageParts.None;
        _messageMinute = new Limiter(_messageLimits.PerMinute, 60);
        _messageDay = new Limiter(_messageLimits.PerDay, 86400);
        _limit = options.PageLimit;
        _size = options.DefaultPageSize;
        _clock = options.Clock ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _cursors = new Cursors(new Sealer(secret), options.CursorLifetime, _clock);
        _hsts = options.Hsts;
        _hstsAge = options.HstsMaxAge;
        _onError = options.OnError;
        _pace = options.Pace;
        _queue = options.Queue;
        _forms = new Sealer(secret);
        _gate = options.Auth is null ? null : new Gate(options.Auth);
        _telemetry = options is { Telemetry: { } telemetry, Auth: { } known }
            ? new TelemetryRecords(telemetry, options.TelemetrySettings ?? new TelemetrySettings(), known, _clock, UnchosenAsync)
            : null;
        _rankingTitles = options.RankingTitles;
        _saves = options.Saves;
        _appBackups = options.AppBackups;
        _appBackupsMode = options.AppBackups?.Mode ?? AppBackupsMode.Off;
        _appBackupParts = options.AppBackups?.Parts ?? AppBackupPartsAsked.None;
        _savesNew = options.Saves?.TakesNew ?? true;
        _groups = options.Groups?.Store;
        _groupsOn = options.Groups?.On ?? true;
        _groupsNew = options.Groups?.TakesNew ?? true;
        if (options.Services is { } levels)
        {
            Services = levels;
        }

        _requests = options.Requests;
        _sync = options.Sync;
        _syncItems = options.SyncItems;
        if (options.Peers is { } grants)
        {
            var seed = grants.Seed;
            if (seed is null)
            {
                seed = new byte[32];
                options.Entropy(seed);
            }

            _grantKey = SigningKey.FromSeed(seed);
            _grantLifetime = grants.Lifetime;
            _sources = grants.Sources;
            _permits = options.Offline is { } offline ? new Permits(offline, _grantKey) : null;
        }

        if (options.Events is { } events)
        {
            _eventOptions = events;
            _hub = new EventHub(events.Store ?? new MemoryEvents(options.Entropy), events.Keep);
        }

        Maintenance = options.Maintenance
            ?? new ServerMaintenance(options.Clock is { } clock ? () => DateTimeOffset.FromUnixTimeSeconds(clock()) : null);
        if (_hub is not null)
        {
            Maintenance.Listen(AnnounceMaintenance);
        }

        if (_hub is not null || _requests is not null)
        {
            library.Subscribe(changes =>
            {
                _ = LibraryChangedAsync(changes).ContinueWith(
                    task => _onError?.Invoke(new ServerRequest("EVENT", Base + "/v1/events"), task.Exception!.GetBaseException()),
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted,
                    TaskScheduler.Default);
            });
        }

        // L-28-12: turned off, what was left is erased
        if (options.Groups is { On: false } unused)
        {
            Task.Run(() => unused.Store.ClearAsync().AsTask()).GetAwaiter().GetResult();
        }

        // L-9.5-36: a server that does not ask erases what it was told before; last, once every option was accepted
        if (options.AppBackups is { Parts: AppBackupPartsAsked.None } untold)
        {
            Task.Run(() => untold.Store.ForgetPartsAsync().AsTask()).GetAwaiter().GetResult();
        }
    }

    /// <summary>
    /// Records an event of the application's own: each caller gets it when its scopes, account and platform allow
    /// (SPEC.md § 18.2), the scope being its type's unless the <paramref name="audience"/> says. Nothing without
    /// <see cref="ServerOptions.Events"/>.
    /// </summary>
    public void Emit(string type, JsonObject data, EventAudience? audience = null)
    {
        ArgumentNullException.ThrowIfNull(type);
        ArgumentNullException.ThrowIfNull(data);
        Record(type, data, audience);
    }

    /// <summary>The server stops: every stream gets <c>shutdown</c>, then ends (SPEC.md § 18.2, L-18.2-2). A client connects again after <paramref name="retry"/> seconds at least.</summary>
    public void Shutdown(int retry = 30) => _hub?.Shutdown(retry);

    /// <summary>The server's <c>uid</c>.</summary>
    public string Uid { get; }

    /// <summary>The server's name, as the handshake says it.</summary>
    public string Name => _name;

    /// <summary>The path every route lives under.</summary>
    public string Base { get; }

    /// <summary>The path of the pairing page (<see cref="ServerAuth.PairPath"/>), or <c>null</c> when the server does not pair: whatever listens hands it requests to this path too.</summary>
    public string? PairPath => _gate?.Auth.PairPath;

    /// <summary>The most a request body may be: a longer one is a 413. Save backups sent in one request, the apps' own ones and telemetry may make it longer than <see cref="BodyLimit"/>.</summary>
    public int RequestBodyLimit => _bodyMax;

    /// <summary>The most an unidentified request body may be: a pairing form is the only body a request without credentials can use.</summary>
    public const int AnonymousBodyLimit = 64 << 10;

    /// <summary>
    /// The most of a request body to read before it is known who sends it: <see cref="RequestBodyLimit"/>, or
    /// <see cref="AnonymousBodyLimit"/> when the server pairs devices and the request carries no <c>Authorization</c>.
    /// </summary>
    /// <param name="headers">The headers of the request.</param>
    public int BodyLimitBeforeAuth(Headers headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        return _gate is null || !string.IsNullOrWhiteSpace(headers["Authorization"]) ? _bodyMax : Math.Min(_bodyMax, AnonymousBodyLimit);
    }

    /// <summary>Whether <paramref name="path"/> is one of the server's: the handshake, or below its base.</summary>
    public bool Owns(string path) => path == WellKnown || CorsRoute(path) || (_gate is not null && _gate.Auth.PairPath == path);

    /// <summary>The answer to <paramref name="request"/>. It never throws but for a cancellation: a failure of the server answers 500 <c>internal</c> (SPEC.md § 12).</summary>
    public async Task<ServerReply> HandleAsync(ServerRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ServerReply reply;
        try
        {
            reply = await DispatchAsync(request, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            reply = ProblemReply(request, Failed(request, error));
        }

        try
        {
            Decorate(request, reply);
        }
        catch
        {
            // A stream already holds its slot: nobody will read it, so give it back
            if (reply.Body is LiveBody live)
            {
                live.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }

            throw;
        }

        return reply;
    }

    private ServerProblemException Failed(ServerRequest request, Exception error)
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

        return ServerProblemException.Internal();
    }

    private long Now() => _clock();

    private async Task<ServerReply> DispatchAsync(ServerRequest request, CancellationToken ct)
    {
        if (request.Method == "OPTIONS" && CorsRoute(request.Path))
        {
            return Preflight(request);
        }

        try
        {
            return await RouteAsync(request, ct).ConfigureAwait(false);
        }
        catch (ServerProblemException problem)
        {
            return ProblemReply(request, problem);
        }
    }

    private async Task<ServerReply> RouteAsync(ServerRequest request, CancellationToken ct)
    {
        Maintenance.Follow(); // what it tells is told before any answer says it (L-4.4-13)
        var path = request.Path;
        var notFound = ServerProblemException.NotFound("No such route on this server.");
        if (_gate is { } page && path == page.Auth.PairPath)
        {
            return await PairPageAsync(request, ct).ConfigureAwait(false);
        }

        var v1 = Base + "/v1";
        if (path == WellKnown || path == v1 || path == v1 + "/")
        {
            var caller = await CallerOfAsync(request, ct).ConfigureAwait(false);
            await DeviceUsedAsync(caller, ct).ConfigureAwait(false);
            if (request.Method is not ("GET" or "HEAD"))
            {
                throw ServerProblemException.MethodNotAllowed(["GET", "HEAD"]);
            }

            Query(request);
            return await HandshakeAsync(request, caller, ct).ConfigureAwait(false);
        }

        if (!path.StartsWith(v1 + "/", StringComparison.Ordinal))
        {
            throw notFound;
        }

        var segments = new List<string>();
        foreach (var part in path[(v1.Length + 1)..].Split('/'))
        {
            segments.Add(PercentDecode(part) ?? throw notFound);
        }

        // The icon is for whoever reaches the server, whatever token it sends (L-4.2-14)
        if (_icon is not null && segments is ["server", "icon", { Length: > 0 }])
        {
            return IconRoute(request, segments[2]);
        }

        if (_gate is not null)
        {
            // Pairing is for whoever reaches the server (SPEC.md § 4.2): it takes no token.
            if (segments is ["pairing"])
            {
                if (request.Method != "POST")
                {
                    throw ServerProblemException.MethodNotAllowed(["POST"]);
                }

                await OpenAsync(request, Anonymous(_gate.Auth.Public), "pairing", null, 0, ct).ConfigureAwait(false);
                return await PairStartAsync(request, ct).ConfigureAwait(false);
            }

            if (segments is ["pairing", { Length: > 0 }])
            {
                if (request.Method != "GET")
                {
                    throw ServerProblemException.MethodNotAllowed(["GET"]);
                }

                await OpenAsync(request, Anonymous(_gate.Auth.Public), "pairing", null, 0, ct).ConfigureAwait(false);
                return await PairPollAsync(request, segments[1], ct).ConfigureAwait(false);
            }
        }

        // A route of a family the server does not have is not one; so a method of a family it has not (writing cheat
        // sets) is one the route does not take.
        var routes = Routes(segments);
        routes.RemoveAll(r => !Offered(r.Family));
        if (routes.Exists(r => r.Family == "telemetry") && !await OfferedAsync("telemetry", ct).ConfigureAwait(false))
        {
            throw notFound;
        }

        if (routes.Count == 0)
        {
            throw notFound;
        }

        // A long poll waits, and writes nothing; deleting an account waits for the others
        var waits = segments is ["events"] or ["changes"] || (request.Method == "DELETE" && segments is ["admin", "users", _]);
        using var work = waits ? null : _underway.Begin();
        var who = await CallerOfAsync(request, ct).ConfigureAwait(false);
        await DeviceUsedAsync(who, ct).ConfigureAwait(false);
        var route = routes.Find(r => r.Methods.Contains(request.Method))
            ?? throw ServerProblemException.MethodNotAllowed(routes.SelectMany(r => r.Methods).Distinct());
        Allow(who, ScopeOfFamily(route.Family));
        await HoldAsync(who, route.Family, ct).ConfigureAwait(false);
        if (route.Family == "sections" && !SectionsFor(who))
        {
            throw ServerProblemException.Unauthorized("The rankings are for the accounts."); // even of a public library (L-5.10-55)
        }

        // A file begun before the maintenance goes on: FileAsync looks
        if (segments is not ["files", _])
        {
            var family = MaintenanceRules.FamilyOf(segments[0], segments is ["changes"] && Query(request).ContainsKey("wait")) ?? route.Family;
            await OpenAsync(request, who, family, null, 0, ct).ConfigureAwait(false);
        }

        return await route.Handler(request, who, segments, ct).ConfigureAwait(false);
    }

    private sealed record Route(string Family, string[] Methods, Func<ServerRequest, Caller, IReadOnlyList<string>, CancellationToken, Task<ServerReply>> Handler);

    private static void Allow(Caller caller, string family)
    {
        // An account's own families are never anonymous, a public library's callers included (SPEC.md § 5.8, § 5.9, § 9.5)
        if (caller.State == CallerState.Anonymous && (caller.Scopes.Count == 0 || family is AnyDevice or EvenFrozen or "account" or "messages" or "app_backups" or "groups" or MessagesOrAdmin))
        {
            throw ServerProblemException.Unauthorized("This server asks for a token: pair this device first.");
        }

        if (family == EvenFrozen)
        {
            return; // a frozen account's device signs out too (L-5.8-7)
        }

        if (caller.State == CallerState.Frozen)
        {
            // Its own messages, unless its operator closed them (L-5.11-8), and nothing else (L-5.11-9)
            if (family is ("messages" or MessagesOrAdmin) && caller.Scopes.Contains("messages") && caller.Suspension?.Messages != false)
            {
                return;
            }

            throw Frozen(caller);
        }

        if (family == AnyDevice)
        {
            return;
        }

        if (family == "events")
        {
            // Whoever may read one kind of event (SPEC.md § 18.2)
            if (!caller.Scopes.Any(EventScopeSet.Contains))
            {
                throw new ServerProblemException(403, "forbidden", "This account may read no event.");
            }

            return;
        }

        if (family == MessagesOrAdmin)
        {
            family = caller.Scopes.Contains("admin") ? "admin" : "messages";
        }

        if (!caller.Scopes.Contains(family))
        {
            throw new ServerProblemException(403, "forbidden", Text.Format($"This account lacks the scope {family}."));
        }
    }

    /// <summary>What a suspended access is answered: the operator's own words when they wrote some (L-5.11-7).</summary>
    private static ServerProblemException Frozen(Caller caller) => caller.Suspension is { Reason: { } reason } said
        ? new ServerProblemException(403, "account_frozen", reason) { DetailLanguage = said.Language ?? string.Empty }
        : new ServerProblemException(403, "account_frozen", "This account may do nothing for now.");

    private static bool Allows(Caller caller, string family)
    {
        try
        {
            Allow(caller, family);
            return true;
        }
        catch (ServerProblemException)
        {
            return false;
        }
    }

    /// <summary>The platforms the server has something for (SPEC.md § 4.2): those of its apps, titles, homebrew and cheat sets, but <c>web</c> (Annex A.7).</summary>
    private async Task<string[]> PlatformsOfAsync(IEnumerable<App> apps, CancellationToken ct)
    {
        if (_fixed is { } fixedPlatforms)
        {
            return fixedPlatforms;
        }

        var found = new HashSet<string>(apps.Select(a => a.Platform), StringComparer.Ordinal);
        if (_library.Offers("titles"))
        {
            found.UnionWith((await _library.TitlesAsync([], ct).ConfigureAwait(false)).Select(t => t.Platform));
        }

        if (_library.Offers("homebrew"))
        {
            found.UnionWith((await _library.HomebrewAsync([], ct).ConfigureAwait(false)).Select(h => h.Platform));
        }

        if (_library.Offers("cheats"))
        {
            found.UnionWith((await _library.CheatsAsync(ct).ConfigureAwait(false)).Select(c => c.Platform));
        }

        found.Remove("web");
        return [.. found.Order(StringComparer.Ordinal)];
    }

    /// <summary>An app with its <c>file</c> completed with the base when it holds an id alone.</summary>
    private App Complete(App app) =>
        app.File.Contains('/', StringComparison.Ordinal) ? app : AppCopy.With(app, file: LanternLibrary.FilePath(Base, app.File));

    private async Task<List<App>> AllAppsAsync(CancellationToken ct) =>
        !_library.HasLibrary ? [] : // a server with no library holds no game (SPEC.md § 6)
        [.. (await _library.AppsAsync(ct).ConfigureAwait(false)).Where(a => a.Platform != "web").Select(Complete)]; // nothing is of `web` (Annex A.7)

    /// <summary>The handshake (SPEC.md § 4.2): the same at <c>/.well-known/lantern</c> and at <c>&lt;base&gt;/v1/</c>, for every caller.</summary>
    private async Task<ServerReply> HandshakeAsync(ServerRequest request, Caller caller, CancellationToken ct)
    {
        var apps = await AllAppsAsync(ct).ConfigureAwait(false);
        await SweepGroupsAsync(null, ct).ConfigureAwait(false);
        var features = await FeaturesAsync(caller, ct).ConfigureAwait(false);

        // One language for both texts (SPEC.md § 4.2)
        var text = _motd ?? _about?.Text;
        IReadOnlyList<string> languages = Languages(request);
        var motdLanguage = text?.LanguageFor(languages, _language);
        var (maintenance, spoken) = await MaintenanceForAsync(caller, motdLanguage is null ? languages : [motdLanguage], features, ct).ConfigureAwait(false);
        var language = spoken ?? motdLanguage ?? _language;
        var messaging = May(caller, "messages") || May(caller, "admin.messages") ? _messageLimits : null;
        var parts = messaging is null ? MessageParts.None : MessageParts;
        var telemetry = features["telemetry"] == Documents.Schema ? _telemetry?.Settings : null;
        var appBackups = features["app_backups"] == Documents.Schema ? _appBackups?.Limits : null;
        var hello = new Handshake
        {
            Schema = Documents.Schema,
            Uid = Uid,
            Name = _name,
            Software = _software is { } s ? new Software { Name = s.Name, Version = s.Version } : null,
            Base = Base,
            Versions = [1],
            Platforms = await PlatformsOfAsync(apps, ct).ConfigureAwait(false),
            Motd = _motd?.In(motdLanguage!),
            About = _about?.Document(_iconDocument, motdLanguage ?? language),
            Account = new Account
            {
                Name = caller.Name,
                State = caller.Word,
                Scopes = caller.Scopes,
                Bound = caller.Name is null ? null : caller.Bound,
                RatingCap = caller.RatingCap,
                Suspension = caller.State == CallerState.Frozen ? SuspensionDocument(caller) : null, // to who it suspends alone (L-5.11-1)
            },
            Auth = _gate is null ? null : new HandshakeAuth { BearerOnly = _gate.Auth.BearerOnly, Skew = _gate.Auth.Skew },
            Features = features,
            Limits = new HandshakeLimits
            {
                PageSize = _limit,
                SaveBody = _saves?.Limits.Body,
                SaveSize = _saves?.Limits.Size,
                SavesKeptPerTitle = _saves?.Limits.Kept,
                SaveLineage = _saves?.Store is ISaveLineageStore ? true : null,
                SavesNew = features["saves"] == Documents.Schema && !SavesNew ? false : null, // absent, true (§ 9.1)
                SavesTotalSize = _saves?.Limits.Total,
                Heartbeat = features["events"] == Documents.Schema ? _eventOptions?.Heartbeat : null,
                EventStreams = features["events"] == Documents.Schema ? _eventOptions?.Streams : null,
                Wait = features["events"] == Documents.Schema ? _eventOptions?.Wait : null,
                SyncItems = features["sync"] == Documents.Schema ? _syncItems : null,
                ActivityDays = _gate is null ? null : _activityDays, // the same for every caller (L-5.8-12)
                MessageSize = messaging?.Size,
                MessagesPerMinute = messaging?.PerMinute,
                MessagesPerDay = messaging?.PerDay,
                MessagesKept = messaging?.Kept,
                MessageDays = messaging?.Days,
                MessageLevels = parts.Quiet ? parts.Levels : null, // a part that is off is absent (L-5.9-24)
                MessageDisplays = parts.Displays.Count > 0 ? parts.Displays : null,
                MessageActions = parts.Actions.Count > 0 ? parts.Actions : null,
                MessageRich = parts.Rich > 0 ? parts.Rich : null,
                MessageImage = parts.Image > 0 ? parts.Image : null,
                MessageViews = parts.Views ? true : null,
                AppBackupSize = appBackups?.Size,
                AppBackupsKept = appBackups?.Kept,
                AppBackupParts = appBackups is null ? null : AskedWord(AppBackupParts),
                AppBackupsNew = appBackups is not null && AppBackupsMode == AppBackupsMode.Closed ? false : null, // absent, true (L-9.5-22)
                GroupsNew = features["groups"] == Documents.Schema && !GroupsNew ? false : null, // absent, true (L-28-5)
                TelemetrySize = telemetry?.Size,
                TelemetryDays = telemetry?.Days,
                TelemetryHistoryDays = telemetry?.Uses.Contains("history") == true ? telemetry.HistoryDays : null, // absent, no limit (L-5.10-35)
                RankingsAccounts = telemetry?.Uses.Contains("rankings") == true ? telemetry.RankingsAccounts : null, // L-5.10-46
            },
            Telemetry = telemetry is null ? null : new HandshakeTelemetry { Sections = telemetry.Sections, Uses = telemetry.Uses },
            Asks = _gate is null ? null : CurrentAsks(), // the same for every caller, before any token (L-4.2-19)
            Peers = features["peers"] == Documents.Schema && _grantKey is not null
                ? new HandshakePeers { Key = _grantKey.PublicKeyBase64, GrantLifetime = _grantLifetime }
                : null,
            Offline = features["offline"] == Documents.Schema && OfflineSettings is var permits
                ? new HandshakeOffline { Lifetime = permits.Lifetime, Peers = permits.Peers }
                : null,
            Language = spoken ?? motdLanguage,
            Maintenance = maintenance,
        };
        var reply = JsonReply(request, 200, hello.ToJson());
        if (hello.Language is not null)
        {
            reply.Headers.Set("Content-Language", language);
        }

        return reply;
    }

    /// <summary><c>suspension</c> as it is read: what the operator wrote for the one suspended, and no more.</summary>
    private static Suspension SuspensionDocument(Caller caller) => SuspensionDocument(caller.SuspensionOf ?? "account", caller.Suspension);

    private static Suspension SuspensionDocument(string of, KeptSuspension? kept) => new()
    {
        Of = of,
        Reason = kept?.Reason,
        Language = kept?.Language,
        Until = kept?.Until is { } until ? ServerTime.FormatRfc3339(until) : null,
    };

    private async Task<ServerReply> AppsPageAsync(ServerRequest request, Dictionary<string, string> q, IReadOnlyList<App> apps, string scope, SortOrder sort, CancellationToken ct)
    {
        var size = Listings.PageSize(q.GetValueOrDefault("page_size"), _size, _limit);
        var releases = sort.Word == "release" ? await ReleasesAsync(ct).ConfigureAwait(false) : [];
        var page = _cursors.Paginate(apps, a => sort.Key(a, releases), size, q.GetValueOrDefault("cursor"), scope);
        return JsonReply(request, 200, new AppsPage
        {
            Schema = Documents.Schema,
            Total = page.Total,
            Items = page.Items,
            Next = page.Next,
        }.ToJson());
    }

    private async Task<List<App>> VisibleAppsAsync(Caller caller, CancellationToken ct)
    {
        var apps = await AllAppsAsync(ct).ConfigureAwait(false);
        if (caller.RatingCap is null)
        {
            return apps;
        }

        var hider = await HiderAsync(caller, ct).ConfigureAwait(false);
        return [.. apps.Where(a => !hider.Hides(a.Platform, a.TitleId))];
    }
}
