// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>Why a holder refuses a request on a permit, for its own journal: the device is told nothing of it (L-27.4-8).</summary>
public enum HolderRefusal
{
    /// <summary>The server refused this holder the list of what was withdrawn, or has not given one.</summary>
    Server,

    /// <summary>Plain HTTP from another device (L-27.4-9).</summary>
    Plain,

    /// <summary>No permit, not one of the server's, or past its end.</summary>
    Permit,

    /// <summary>The permit of another account than the one this console serves.</summary>
    Account,

    /// <summary>A request made for another holder (L-27.4-11).</summary>
    Holder,

    /// <summary>A signature that is not the permit's device's, too old, or already seen.</summary>
    Signature,

    /// <summary>The file is not proven to be in the permit's list.</summary>
    Proof,

    /// <summary>The device or the file was withdrawn since the permit.</summary>
    Withdrawn,

    /// <summary>Too many requests to remember.</summary>
    Busy,
}

/// <summary>What a holder keeps over a restart (L-27.4-7), as JSON the same in every language of the SDK.</summary>
/// <param name="Time">The last time its server gave, in Unix seconds.</param>
/// <param name="Refused">Whether its server refused it the list.</param>
/// <param name="Withdrawn">That list, as it was signed.</param>
/// <param name="Card">The card its server gave a console that shares (L-27.5-10).</param>
public sealed record HolderState(long Time = 0, bool Refused = false, JsonElement? Withdrawn = null, string? Card = null)
{
    /// <summary>What to keep.</summary>
    public JsonObject ToJson()
    {
        var kept = new JsonObject
        {
            ["time"] = Time,
            ["refused"] = Refused,
            ["withdrawn"] = Withdrawn is { ValueKind: JsonValueKind.Object } list ? JsonObject.Create(list) : null,
        };
        if (Card is not null)
        {
            kept["card"] = Card;
        }

        return kept;
    }

    /// <summary>What <see cref="ToJson"/> gave; a holder reads the list's signature again.</summary>
    public static HolderState FromJson(JsonElement document) => new(
        OfflineRules.Member(document, "time") is { } time ? OfflineRules.Count(time) ?? 0 : 0,
        OfflineRules.Member(document, "refused") is { ValueKind: JsonValueKind.True },
        OfflineRules.Member(document, "withdrawn") is { ValueKind: JsonValueKind.Object } list ? list.Clone() : null,
        OfflineRules.Member(document, "card") is { ValueKind: JsonValueKind.String } card ? card.GetString() : null);
}

/// <summary>What a <see cref="Holder"/> goes by.</summary>
public sealed record HolderOptions
{
    /// <summary>Its server's <c>uid</c>, read over a connection it authenticated (L-27.4-1).</summary>
    public required string Uid { get; init; }

    /// <summary>Its server's grant key (<c>peers.key</c>), 32 bytes, read the same way.</summary>
    public required ReadOnlyMemory<byte> Key { get; init; }

    /// <summary>Asks that server for what was withdrawn: <see cref="LanternClient.AskWithdrawnAsync"/>.</summary>
    public required Func<CancellationToken, Task<WithdrawnAnswer>> Ask { get; init; }

    /// <summary>What <see cref="Holder.State"/> gave before a restart. Without it, a holder that starts while its server is away serves nobody (L-27.4-7).</summary>
    public HolderState? Kept { get; init; }

    /// <summary>Keeps the state each time the server was asked, one call at a time.</summary>
    public Func<HolderState, Task>? Save { get; init; }

    /// <summary>Told when <see cref="Save"/> fails: what the holder may serve now is served all the same.</summary>
    public Action<Exception>? OnError { get; init; }

    /// <summary>The value of its own account, the only one served (§ 27.5): <c>KeptPermit.Says.Account</c>; <c>null</c> serves all those of the server.</summary>
    public string? Account { get; init; }

    /// <summary>The fingerprint of the certificate it shows; <c>null</c> over plain HTTP, which it takes on loopback alone.</summary>
    public string? Spki { get; init; }

    /// <summary>
    /// The names of a mirror whose certificate another program holds, a proxy on this device, enough without the fingerprint
    /// (<c>north.example.org</c>, with its port unless it is 443).
    /// </summary>
    public IReadOnlyCollection<string> Hosts { get; init; } = [];

    /// <summary>Its clock, in Unix seconds; the device's by default.</summary>
    public Func<long>? Now { get; init; }

    /// <summary>A clock that counts the time that goes by, asleep too.</summary>
    public Func<TimeSpan>? Elapsed { get; init; }
}

/// <summary>
/// Answers whether a request on a permit may have a file (SPEC.md § 27.4), for a mirror or a console that shares. It asks its
/// server each minute what was withdrawn, and goes by the last answer while that server is away. It is safe for concurrent use.
/// </summary>
/// <example>
/// <code>
/// var holder = new Holder(new HolderOptions { Uid = uid, Key = key, Ask = client.AskWithdrawnAsync });
/// _ = holder.WatchAsync(stopping);
/// // For GET /v1/blobs/sha256/{sha}: refused alike, whether it has the file or not
/// var reply = await holder.RefuseAsync(request, sha) ?? Serve(request, sha);
/// </code>
/// </example>
public sealed class Holder
{
    // How long a request waits for the answer of the server, a little more than the question lasts.
    private static readonly TimeSpan Patience = OfflineRules.AskTimeout + TimeSpan.FromSeconds(1);

    private readonly HolderOptions _options;
    private readonly HashSet<string> _hosts;
    private readonly Func<long> _clock;
    private readonly Func<TimeSpan> _elapsed;
    private readonly NonceCache _nonces = new(2 * OfflineRules.Skew);
    private readonly Lock _gate = new();
    private HolderState _kept;
    private Withdrawn? _withdrawn;
    private TimeSpan? _began;
    private TimeSpan? _ended;
    private Task? _asking;

    /// <summary>A holder of the files of one server.</summary>
    /// <exception cref="DocumentException">An option that is not of its form.</exception>
    public Holder(HolderOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!Uid.IsUuid(options.Uid))
        {
            throw new DocumentException("uid", "not a server's uid");
        }

        if (options.Key.Length != 32)
        {
            throw new DocumentException("key", "a grant key is 32 bytes");
        }

        if (options.Account is { } account && !OfflineRules.IsAccount(account))
        {
            throw new DocumentException("account", "a permit's account is 8 to 64 characters of base64url");
        }

        if (options.Spki is { } spki && !Vocabulary.IsLowerSha256(spki))
        {
            throw new DocumentException("spki", "the SHA-256 of the certificate's key, in lower-case hex");
        }

        _options = options;
        _hosts = new HashSet<string>(options.Hosts, StringComparer.OrdinalIgnoreCase);
        _clock = options.Now ?? (() => DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        _elapsed = options.Elapsed ?? AwakeAndAsleep(() => Stopwatch.GetElapsedTime(0), () => DateTimeOffset.UtcNow);
        _kept = options.Kept ?? new HolderState();
        _withdrawn = OfflineRules.ReadWithdrawn(_kept.Withdrawn, options.Uid, options.Key.Span);
        if (_withdrawn is { } list)
        {
            _kept = _kept with { Time = Math.Max(_kept.Time, list.Iat) };
        }
    }

    /// <summary>What outlives a restart (L-27.4-7), with the server's <c>uid</c> and key, which are its owner's to keep.</summary>
    public HolderState State
    {
        get
        {
            lock (_gate)
            {
                return _kept;
            }
        }
    }

    /// <summary>
    /// The card that its server gave a console that shares, by which clients know it (§ 27.5), for
    /// <c>GET &lt;origin&gt;/v1/offline/cards/{uid}</c>, after a restart too (L-27.5-10); <c>null</c> without one: 404.
    /// </summary>
    /// <remarks>
    /// Set what <see cref="LanternClient.ShareCardAsync"/> gave, each day, and <c>null</c> once that server refuses one.
    /// <see cref="HolderOptions.Save"/> has it with the next question, a minute later at most, and <see cref="State"/> at once.
    /// The <c>uid</c> and the certificate that it names are the console's to keep.
    /// </remarks>
    public string? Card
    {
        get => State.Card;
        set
        {
            lock (_gate)
            {
                _kept = _kept with { Card = value };
            }
        }
    }

    /// <summary>
    /// The time it goes by, in Unix seconds, which the <c>Date</c> of its answers gives (L-27.4-3): its clock, never before the
    /// last time its server gave (L-27.4-2).
    /// </summary>
    public long Now => Math.Max(_clock(), State.Time);

    /// <summary><see cref="Now"/> as a <c>Date</c>, for the answers of a file it serves.</summary>
    public string Date => ServerTime.FormatHttpDate(Now);

    /// <summary>
    /// Asks the server again when it is time, and says whether this holder may serve on permits (L-27.4-5). It waits for the
    /// answer when the last one is too old to go by.
    /// </summary>
    public async Task<bool> FollowAsync(CancellationToken cancellationToken = default) =>
        await CurrentAsync(cancellationToken).ConfigureAwait(false) is not null;

    /// <summary>Asks each minute until <paramref name="cancellationToken"/> ends it, so that no request waits for the answer.</summary>
    public async Task WatchAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                if (Question() is { } asking)
                {
                    await asking.WaitAsync(cancellationToken).ConfigureAwait(false);
                }

                TimeSpan left;
                lock (_gate)
                {
                    left = OfflineRules.AskEvery - (_elapsed() - (_began ?? TimeSpan.Zero));
                }

                await Task.Delay(TimeSpan.FromMilliseconds(Math.Clamp(left.TotalMilliseconds, 100, OfflineRules.AskEvery.TotalMilliseconds)), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return;
            }
        }
    }

    /// <summary>
    /// The answer to a request, on a permit, that may not have the file <paramref name="sha256"/>, that of its path;
    /// <c>null</c> when it may.
    /// </summary>
    /// <remarks>
    /// The same 403 <c>forbidden</c> whatever the reason, whether this holder has the file or not (L-27.4-8), or 429. The 404 of
    /// a file it does not have is for a request that passed. Give <see cref="Date"/> as the <c>Date</c> of the answers to those
    /// too: with it a client whose clock is wrong signs again (L-27.4-3).
    /// </remarks>
    public async Task<ServerReply?> RefuseAsync(ServerRequest request, string sha256, CancellationToken cancellationToken = default)
    {
        if (await WhyNotAsync(request, sha256, cancellationToken).ConfigureAwait(false) is not { } why)
        {
            return null;
        }

        var problem = why == HolderRefusal.Busy
            ? ServerProblemException.SlowDown(60, "Too many requests on this permit.")
            : new ServerProblemException(403, "forbidden", "A permit of this holder's server that lists this file, with its proof, signed by its device for this holder (SPEC.md § 27.4).");
        var reply = LanternServer.ProblemReply(request, problem);
        reply.Headers.Set("Date", Date);
        return reply;
    }

    /// <summary>Why this request may not have the file <paramref name="sha256"/>, that of its path; <c>null</c> when it may. A nonce is taken once: ask it once for a request.</summary>
    public async Task<HolderRefusal?> WhyNotAsync(ServerRequest request, string sha256, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(sha256);
        string Header(string name) => request.Headers[name] ?? string.Empty;
        var host = Header("Host").Trim();
        var scheme = "https";
        if (!request.Secure)
        {
            // The address it came from, and not the Host it names, says whether it stayed on this device (L-27.4-9).
            if (!IPAddress.TryParse(request.Remote, out var from) || !IPAddress.IsLoopback(from))
            {
                return HolderRefusal.Plain;
            }

            // Otherwise from the proxy, on this device, that holds the certificate (L-27.4-11).
            if (!_hosts.Contains(host))
            {
                scheme = "http";
            }
        }

        string uri;
        try
        {
            uri = Signatures.ReceivedUri(scheme, host, request.Query.Length == 0 ? request.Path : request.Path + "?" + request.Query);
        }
        catch (Exception error) when (error is LanternException or ArgumentException or FormatException)
        {
            return HolderRefusal.Holder;
        }

        if (await CurrentAsync(cancellationToken).ConfigureAwait(false) is not { } current)
        {
            return HolderRefusal.Server;
        }

        if (!Uri.TryCreate(uri, UriKind.Absolute, out var url))
        {
            return HolderRefusal.Holder;
        }

        var secure = url.Scheme == Uri.UriSchemeHttps;
        if (!secure && !Origins.IsLoopback(url.Host))
        {
            return HolderRefusal.Plain; // never in clear (L-27.4-9)
        }

        var (withdrawn, now) = current;
        if (OfflineRules.ReadPermit(Header(OfflineRules.PermitHeader), _options.Uid, _options.Key.Span) is not { } permit || permit.Exp < now)
        {
            return HolderRefusal.Permit;
        }

        if (_options.Account is { } account && account != permit.Account)
        {
            return HolderRefusal.Account;
        }

        // Without a certificate it says nothing of one: enough in clear alone, on this device.
        var presented = _options.Spki ?? (secure ? null : OfflineRules.NoCertificate);
        var mine = presented is not null && Header(OfflineRules.HolderHeader) == presented;
        if (!mine && !_hosts.Contains(uri.Split('/')[2]))
        {
            return HolderRefusal.Holder; // made for another holder, which sent it on (L-27.4-11)
        }

        if (OfflineRules.ReadProof(Header(OfflineRules.ProofHeader)) is not { } proof
            || !OfflineRules.ProofLeads(sha256, proof.Place, permit.Count, proof.Path, permit.Root))
        {
            return HolderRefusal.Proof;
        }

        if (withdrawn.Ends(permit, sha256))
        {
            return HolderRefusal.Withdrawn;
        }

        var named = KeptPermit.Named(Header(OfflineRules.PermitHeader), Header(OfflineRules.ProofHeader), Header(OfflineRules.HolderHeader));
        VerifiedSignature signed;
        try
        {
            signed = Signatures.VerifySignature(
                request.Method, uri, named, new RequestHeaders { SignatureInput = Header("Signature-Input"), Signature = Header("Signature") },
                permit.Key.Span, withToken: false, withBody: false, now, OfflineRules.Skew);
        }
        catch (SignatureRefusedException)
        {
            return HolderRefusal.Signature;
        }

        // Last: a nonce is remembered for a request that may be served alone, so that others do not fill the memory.
        try
        {
            return _nonces.Take(signed.KeyId, signed.Nonce, _elapsed().TotalSeconds, null) ? null : HolderRefusal.Signature;
        }
        catch (NonceCacheFullException)
        {
            return HolderRefusal.Busy;
        }
    }

    /// <summary>
    /// A clock that goes on while the device sleeps, which the monotonic clock alone may not count: a console that wakes up asked
    /// its server long ago. It takes whichever moved the most, the monotonic clock or the device's; a device's clock put back
    /// counts for nothing.
    /// </summary>
    internal static Func<TimeSpan> AwakeAndAsleep(Func<TimeSpan> steady, Func<DateTimeOffset> wall)
    {
        var gate = new Lock();
        var (lastSteady, lastWall, total) = (steady(), wall(), TimeSpan.Zero);
        return () =>
        {
            lock (gate)
            {
                var (nowSteady, nowWall) = (steady(), wall());
                var (awake, slept) = (nowSteady - lastSteady, nowWall - lastWall);
                total += awake > slept ? awake : slept;
                (lastSteady, lastWall) = (nowSteady, nowWall);
                return total;
            }
        };
    }

    // Whether a question of `since` is a minute old, or there was none.
    private static bool Due(TimeSpan now, TimeSpan? since) => since is not { } at || now < at || now - at >= OfflineRules.AskEvery;

    // Asks the server when it is time and nobody else does; the question under way, if there is one.
    private Task? Question()
    {
        lock (_gate)
        {
            var at = _elapsed();
            if (_asking is null && Due(at, _began))
            {
                _began = at;
                // Others wait for the answer: the request that asked may go away.
                _asking = Task.Run(AskAsync, CancellationToken.None);
            }

            return _asking;
        }
    }

    private async Task AskAsync()
    {
        WithdrawnAnswer said;
        using (var limit = new CancellationTokenSource(OfflineRules.AskTimeout))
        {
            try
            {
                said = await _options.Ask(limit.Token).WaitAsync(limit.Token).ConfigureAwait(false) ?? new WithdrawnAnswer();
            }
#pragma warning disable CA1031 // Whatever the application's function throws, the server gave no answer
            catch (Exception)
#pragma warning restore CA1031
            {
                said = new WithdrawnAnswer();
            }
        }

        HolderState state;
        lock (_gate)
        {
            Learn(said);
            _ended = _elapsed();
            state = _kept;
        }

        if (_options.Save is { } save)
        {
            // Before the next question, so that an older state never comes after.
            try
            {
                await save(state).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // The state not kept costs a restart, never what is served now
            catch (Exception error)
            {
                try
                {
                    _options.OnError?.Invoke(error);
                }
                catch (Exception)
                {
                    // Nobody is left to tell.
                }
            }
#pragma warning restore CA1031
        }

        lock (_gate)
        {
            _asking = null;
        }
    }

    // Takes the server's answer in.
    private void Learn(WithdrawnAnswer said)
    {
        if (said.Date is { } date)
        {
            _kept = _kept with { Time = Math.Max(_kept.Time, date) }; // of any answer (L-27.4-2)
        }

        if (said.Status == 200)
        {
            var found = OfflineRules.ReadWithdrawn(said.Document, _options.Uid, _options.Key.Span);
            _kept = _kept with { Refused = found is null }; // it no longer signs with the key this holder knows
            if (found is null)
            {
                return;
            }

            _kept = _kept with { Time = Math.Max(_kept.Time, found.Iat) };
            if (_withdrawn is null || found.Iat >= _withdrawn.Iat)
            {
                // Never an older one (L-27.4-6).
                _withdrawn = found;
                _kept = _kept with { Withdrawn = said.Document?.Clone() };
            }
        }
        else if (said.Status is < 500 and not (408 or 429))
        {
            _kept = _kept with { Refused = true };
        }
    }

    // The list to go by, and the time; null when this holder may not serve.
    private async Task<(Withdrawn List, long Now)?> CurrentAsync(CancellationToken ct)
    {
        var asking = Question();
        bool wait;
        lock (_gate)
        {
            wait = Due(_elapsed(), _ended);
        }

        if (wait && asking is not null)
        {
            try
            {
                await asking.WaitAsync(Patience, ct).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // It goes by what it has.
            }
        }

        lock (_gate)
        {
            return _kept.Refused || Due(_elapsed(), _ended) || _withdrawn is not { } list ? null : (list, Math.Max(_clock(), _kept.Time));
        }
    }
}
