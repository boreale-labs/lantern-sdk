// SPDX-License-Identifier: MIT

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern;

/// <summary>
/// A pairing under way (SPEC.md § 5.2). Show <see cref="Code"/>, <see cref="Verify"/> and <see cref="Fingerprint"/>
/// (the short fingerprint of the key of the server the client talks to: the user compares it with the one the
/// server's page shows), and <see cref="VerifyComplete"/> as a QR code the client draws, the code and the
/// fingerprint kept next to it. Then <see cref="LanternClient.WaitForPairingAsync"/>, or
/// <see cref="LanternClient.PollPairingAsync"/> every <see cref="Interval"/>.
/// <para>
/// While it waits, <see cref="Progress"/> is what to show under the code (L-5.2-21): the state in words, and the seconds
/// left, counted by a clock that does not jump from the last <c>expires</c> the server gave, never from a date. At the end,
/// stop polling, say which end it was, and offer a new code: ask for none without that press (Annex B.27).
/// </para>
/// </summary>
public sealed class Pairing
{
    internal Pairing(PairingCode document, SigningKey? key, string? spki, string pollUrl, DateTimeOffset started)
    {
        Document = document;
        Key = key;
        Spki = spki;
        PollUrl = pollUrl;
        Interval = TimeSpan.FromSeconds(document.Interval);
        Started = started;
        _began = Clock();
    }

    private TimeSpan _began;

    // The seconds left when the server last said, and when that was read; null before, and with an older server.
    private (TimeSpan At, int Left)? _said;

    /// <summary>A clock that does not jump, which the code's life is counted by (a test brings its own, with <see cref="Restart"/>).</summary>
    internal Func<TimeSpan> Clock { get; private set; } = () => Stopwatch.GetElapsedTime(0);

    /// <summary>Counts the code's life again from now, by <paramref name="clock"/>.</summary>
    internal void Restart(Func<TimeSpan> clock) => (Clock, _began, _said) = (clock, clock(), null);

    /// <summary>The server's pairing code document.</summary>
    public PairingCode Document { get; }

    /// <summary>The device key the token will be bound to; <c>null</c> for a bearer-only pairing.</summary>
    public SigningKey? Key { get; }

    /// <summary>The fingerprint of the key of the server's connection (hex); <c>null</c> over plain HTTP.</summary>
    public string? Spki { get; }

    /// <summary>The address to poll, on the server's origin.</summary>
    public string PollUrl { get; }

    /// <summary>The time between two polls.</summary>
    public TimeSpan Interval { get; }

    /// <summary>When the pairing started.</summary>
    public DateTimeOffset Started { get; }

    /// <summary>What the user types or compares.</summary>
    public string Code => Document.Code;

    /// <summary>The server's approval page.</summary>
    public string Verify => Document.Verify;

    /// <summary>The QR code's text: <see cref="Verify"/> with the code in its query.</summary>
    public string VerifyComplete => Document.VerifyComplete.Length > 0 ? Document.VerifyComplete : Document.Verify;

    /// <summary>The short fingerprint of the server's key as this client sees it; <c>null</c> over plain HTTP.</summary>
    public string? Fingerprint => Spki is null ? null : Lantern.Spki.ShortFingerprint(Spki);

    /// <summary>Whether the code has run out, by the date it was given at: <see cref="Expired"/> counts without a date.</summary>
    public bool IsExpired(DateTimeOffset now) => now - Started >= TimeSpan.FromSeconds(Document.Expires);

    /// <summary>Where it stands, as the last poll said: one of <see cref="AsksRules.PairingStates"/>.</summary>
    public string State { get; private set; } = "waiting";

    /// <summary>Told after each poll where the pairing stands (<see cref="Progress"/>), and at the end which one it was.</summary>
    public Action<PairingProgress>? OnProgress { get; set; }

    /// <summary>When the code ends, by <see cref="Clock"/>: from the server's last <c>expires</c>, or from the code's own.</summary>
    private TimeSpan Deadline => _said is { } said ? said.At + TimeSpan.FromSeconds(said.Left) : _began + TimeSpan.FromSeconds(Document.Expires);

    /// <summary>The time left to the code, by this device's own count; zero once there is none.</summary>
    public TimeSpan Left => Deadline - Clock() is var left && left > TimeSpan.Zero ? left : TimeSpan.Zero;

    /// <summary>Whether the code has run out, by this device's own count since the last <c>expires</c> it read (L-5.2-21).</summary>
    public bool Expired => Clock() >= Deadline;

    /// <summary>
    /// What to show now: the state and the whole seconds left; <c>expired</c> once the count is over, whatever the server
    /// last said.
    /// </summary>
    public PairingProgress Progress => State is "waiting" or "seen"
        ? AsksRules.State(202, new JsonObject { ["state"] = State }, (int)Math.Ceiling(Left.TotalSeconds))
        : new PairingProgress(State);

    /// <summary>
    /// Takes a poll's answer, its status and its body (<c>null</c> without one): the state, and the server's <c>expires</c>
    /// when it gave one that can be (L-5.2-19, L-5.2-20). Gives what to show.
    /// </summary>
    internal PairingProgress Read(int status, JsonNode? doc = null)
    {
        var now = Clock();
        var counted = (int)Math.Ceiling(Math.Max(0.0, (Deadline - now).TotalSeconds));
        var found = AsksRules.State(status, doc, counted);
        if (found.Left is { } left && left != counted)
        {
            _said = (now, left);
        }

        State = found.State;
        return found;
    }

    /// <summary>The count is over: no poll leaves any more.</summary>
    internal void Ended() => State = "expired";

    internal void Tell() => OnProgress?.Invoke(Progress);
}

/// <summary>Options of <see cref="LanternClient.PairAsync"/>.</summary>
public sealed record PairOptions
{
    /// <summary>
    /// The device key. When <c>null</c>, unless <see cref="Bearer"/> is set, the key <see cref="Store"/> keeps for this
    /// server is used, and a new one is made when there is none.
    /// </summary>
    public SigningKey? Key { get; init; }

    /// <summary>
    /// Where the app keeps its servers. The key it keeps for this server is sent again, so that a suspension is not lifted
    /// by pairing again (SPEC.md § 5.4, § 5.11): only for the same <c>uid</c>, at the same origin or with the key pinned
    /// there (L-5.4-17, L-5.4-18). Give <see cref="LanternClient.WaitForPairingAsync"/> the same one.
    /// </summary>
    public IServerStore? Store { get; init; }

    /// <summary>Asks for a token bound to no key (a server may refuse it).</summary>
    public bool Bearer { get; init; }

    /// <summary>An invitation's code (SPEC.md § 5.5).</summary>
    public string? Invitation { get; init; }

    /// <summary>The application, its name and version, which whoever approves and the account's user see (SPEC.md § 5.2).</summary>
    public ClientApp? App { get; init; }

    /// <summary>
    /// Where the server requires something (the handshake's <c>asks</c>, SPEC.md § 5.10), the required choices that its user
    /// accepted on the screen shown first: <see cref="PairingPlan.Agreed"/>. It is sent only to such a server.
    /// </summary>
    public IReadOnlyList<string>? Agreed { get; init; }

    /// <summary>
    /// Where the server requires a service whose scope is asked for (SPEC.md § 5.12), those that its user accepted:
    /// <see cref="ServicesPlan.AgreedServices"/>. Only the required ones are sent, and only to such a server.
    /// </summary>
    public IReadOnlyList<string>? AgreedServices { get; init; }

    // The invitation's code is a secret: it is kept out of logs and debugger output.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"Bearer = {Bearer}, Invitation = {(Invitation is null ? "null" : "***")}");
        return true;
    }
}

public sealed partial class LanternClient
{
    /// <summary>
    /// Starts a pairing (SPEC.md § 5.2): the server gives a code, and the user approves it on the server's side.
    /// Over a connection no CA vouches for (trust on first use), the key seen is pinned from here on.
    /// </summary>
    /// <param name="device">The device's name, 512 bytes at most, without control characters.</param>
    /// <param name="scopes">The scopes asked for.</param>
    /// <param name="options">The device key, a bearer-only token, an invitation, the application, what its user agreed to.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="NotAgreedException">Nothing was sent: the server requires a use that <see cref="PairOptions.Agreed"/> lacks, a service that <see cref="PairOptions.AgreedServices"/> lacks, or a choice or a service that this version does not know.</exception>
    public async Task<Pairing> PairAsync(string device, IEnumerable<string> scopes, PairOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        ArgumentNullException.ThrowIfNull(scopes);
        options ??= new PairOptions();
        CheckDevice(device);

        var asked = scopes.Distinct(StringComparer.Ordinal).ToList();
        if (asked.Count == 0)
        {
            throw new DocumentException("scopes", "ask for one scope at least");
        }

        if (Hello is null)
        {
            await HandshakeAsync(cancellationToken).ConfigureAwait(false);
        }

        var agreed = AgreedFor(options.Agreed);
        var services = AgreedServicesFor(asked, options.AgreedServices);
        var key = options.Key ?? (options.Bearer ? null : await DeviceKeyAsync(options.Store, cancellationToken).ConfigureAwait(false));
        var request = new PairingRequest
        {
            Schema = Documents.Schema,
            Device = device,
            Scopes = asked,
            Key = key?.Document,
            Invitation = options.Invitation,
            App = options.App,
            Agreed = agreed,
            AgreedServices = services,
        };
        var call = new Call("pairing", "/pairing")
        {
            Method = "POST",
            Body = Encoding.UTF8.GetBytes(request.ToJson().ToJsonString()),
            JsonBody = true,
            Anonymous = true,
        };
        var reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        var code = Document(reply.Body, "pairing", PairingCode.FromJson);
        Pairings.CheckCode(code, _root);
        var spki = LastSpki;
        if (spki is not null)
        {
            Transport.PinSeen(spki);
        }

        var poll = OnOriginUrl(code.Poll, "pairing poll");
        return new Pairing(code, key, spki, poll, DateTimeOffset.UtcNow);
    }

    /// <summary>
    /// The key to pair with: the one <paramref name="store"/> keeps for this server when it was made for it (same
    /// <c>uid</c>, then the same origin or pinned key: L-5.4-17, L-5.4-18), a new one otherwise.
    /// </summary>
    private async Task<SigningKey> DeviceKeyAsync(IServerStore? store, CancellationToken cancellationToken)
    {
        if (store is not null && Hello is { } hello
            && await store.GetKeptKeyAsync(hello.Uid, cancellationToken).ConfigureAwait(false) is { } kept
            && kept.Serves(_root + "/", LastSpki))
        {
            try
            {
                return SigningKey.FromSeedBase64(kept.Key);
            }
            catch (DocumentException)
            {
                // not a seed: a new key
            }
        }

        return SigningKey.Generate(_options.Entropy);
    }

    /// <summary>
    /// What a pairing request says in <c>agreed</c>, by the handshake's <c>asks</c>: nothing to a server that requires
    /// nothing (L-5.10-72), the required choices its user agreed to otherwise. A section may lack, which the app may not
    /// read.
    /// </summary>
    /// <exception cref="NotAgreedException">Before anything is sent: the server requires a choice that this version does not know (L-5.10-71), or a use that <paramref name="agreed"/> lacks (L-5.10-70).</exception>
    private List<string>? AgreedFor(IReadOnlyList<string>? agreed)
    {
        var said = AsksRules.Read(Hello?.Asks);
        if (said.Older)
        {
            throw new NotAgreedException("older");
        }

        if (said.Required.Count == 0)
        {
            return null;
        }

        var accepted = (agreed ?? []).ToHashSet(StringComparer.Ordinal);
        if (agreed is null || said.Required.Any(c => TelemetryRules.Uses.Contains(c) && !accepted.Contains(c)))
        {
            throw new NotAgreedException("refused");
        }

        return [.. said.Required.Where(accepted.Contains)];
    }

    /// <summary>
    /// What a pairing request says in <c>agreed_services</c>: nothing to a server that requires no service of those asked
    /// for (L-5.12-8), the required ones its user agreed to otherwise.
    /// </summary>
    /// <exception cref="NotAgreedException">Before anything is sent: the server requires a service that this version does not know (L-5.12-7), or one that <paramref name="agreedServices"/> lacks (L-5.12-13).</exception>
    private IReadOnlyList<string>? AgreedServicesFor(IReadOnlyList<string> scopes, IReadOnlyList<string>? agreedServices)
    {
        var plan = AsksRules.PlanServices(Hello?.Asks, scopes, agreedServices ?? []);
        return plan.Why is { } why ? throw new NotAgreedException(why) : plan.AgreedServices;
    }

    /// <summary>
    /// Polls once: the token once the user approved (the client then uses it), <c>null</c> while the server waits
    /// (<c>202</c>). <see cref="Pairing.Progress"/> then says where the pairing stands, and the seconds left.
    /// </summary>
    /// <exception cref="ProblemException"><c>410</c> when the code is refused, expired, collected or unknown; <c>429</c> (<c>slow_down</c>) when polled too often.</exception>
    public async Task<PairingToken?> PollPairingAsync(Pairing pairing, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pairing);
        var call = new Call("pairing poll", string.Empty)
        {
            Url = pairing.PollUrl,
            Anonymous = true,
            Signer = pairing.Key,
            Statuses = [200, 202],
        };
        Reply reply;
        try
        {
            reply = await SendAsync(call, cancellationToken).ConfigureAwait(false);
        }
        catch (ProblemException gone) when (gone.Kind == ProblemKind.Gone)
        {
            // refused or expired when the server says which, ended otherwise (L-5.2-20)
            pairing.Read(410, gone.Problem?.ToJson());
            throw;
        }

        if (reply.Status == 202)
        {
            pairing.Read(202, WaitingState(reply.Body));
            return null;
        }

        var token = Document(reply.Body, "pairing poll", PairingToken.FromJson);
        pairing.Read(200);
        SetToken(token.Token, token.Bound is null or true ? pairing.Key : null);
        return token;
    }

    /// <summary>A 202's body, read without trust: one that is not a small JSON object is none (L-5.2-19).</summary>
    private static JsonObject? WaitingState(byte[] body)
    {
        if (body.Length == 0)
        {
            return null;
        }

        try
        {
            var doc = LanternJson.Load(body, new LoadOptions { Limit = WaitingBody, Where = "pairing state" });
            return doc.ValueKind == JsonValueKind.Object ? JsonObject.Create(doc) : null;
        }
        catch (DocumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// Polls until the user approves, the code expires (<see cref="ProblemException"/> of kind
    /// <see cref="ProblemKind.Gone"/>) or the call is cancelled, then reads the handshake again (the account is the
    /// paired one now) and gives the record to keep; it is saved to <paramref name="store"/> when one is given.
    /// <see cref="Pairing.OnProgress"/> is told after each poll where the pairing stands and the seconds left (L-5.2-21), and
    /// at the end which one it was: <c>refused</c>, <c>expired</c>, or <c>ended</c> when the server did not say.
    /// </summary>
    /// <param name="pairing">The pairing.</param>
    /// <param name="store">Where to keep the record, if anywhere.</param>
    /// <param name="wait">Waits between two polls; <see cref="Task.Delay(TimeSpan, CancellationToken)"/> by default (a test brings its own).</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    public async Task<ServerRecord> WaitForPairingAsync(
        Pairing pairing,
        IServerStore? store = null,
        Func<TimeSpan, CancellationToken, Task>? wait = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pairing);
        wait ??= Task.Delay;
        var interval = pairing.Interval;
        while (true)
        {
            if (pairing.Expired)
            {
                pairing.Ended();
                pairing.Tell();
                throw new ProblemException(410, ProblemKind.Gone, detail: "the pairing code expired");
            }

            PairingToken? token;
            try
            {
                token = await PollPairingAsync(pairing, cancellationToken).ConfigureAwait(false);
            }
            catch (ProblemException slow) when (slow.Kind == ProblemKind.SlowDown)
            {
                var retry = TimeSpan.FromSeconds(slow.RetryAfter ?? 0);
                interval = TimeSpan.FromTicks(Math.Max((interval + TimeSpan.FromSeconds(5)).Ticks, retry.Ticks));
                token = null;
            }
            catch (ProblemException gone) when (gone.Kind == ProblemKind.Gone)
            {
                pairing.Tell();
                throw;
            }
            catch (ProblemException closed) when (closed.Kind == ProblemKind.InMaintenance)
            {
                // The code lives on, if the server is back before it expires
                var retry = TimeSpan.FromSeconds(closed.RetryAfter ?? 0);
                await wait(retry > interval ? retry : interval, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (token is not null)
            {
                await HandshakeAsync(cancellationToken).ConfigureAwait(false);
                var record = Record(pairing, token);
                if (store is not null)
                {
                    await store.SaveAsync(record, cancellationToken).ConfigureAwait(false);
                }

                return record;
            }

            pairing.Tell();
            await wait(interval, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// What a client keeps of a server once paired (SPEC.md § 5.3): its uid, the key it pinned when no CA vouched
    /// for it, the token and the device key.
    /// </summary>
    private ServerRecord Record(Pairing pairing, PairingToken token)
    {
        var hello = Hello ?? throw new DocumentException("handshake", "no handshake yet");
        var bound = token.Bound is null or true;
        return new ServerRecord
        {
            Uid = hello.Uid,
            Url = _root + "/",
            Token = token.Token,
            Name = hello.Name,
            Spki = pairing.Spki ?? string.Empty,
            Scopes = token.Scopes,
            Paired = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
            Key = pairing.Key is not null && bound ? pairing.Key.SeedBase64 : string.Empty,
            Bound = token.Bound == true,
            RatingCap = token.RatingCap?.ToJson(),
        };
    }
}

/// <summary>What a client checks in a pairing code and an invitation's link before it shows or pins anything.</summary>
public static class Pairings
{
    /// <summary>
    /// Makes the checks a client makes on a pairing code before it shows anything (SPEC.md § 5.2): <c>verify</c> is an
    /// address it may open (HTTPS, or HTTP on loopback); <c>verify_complete</c> is on <c>verify</c>'s origin with the
    /// code in its query; the poll address is on the server's origin (<paramref name="root"/>).
    /// </summary>
    /// <exception cref="DocumentException">The code is not one to show.</exception>
    public static void CheckCode(PairingCode code, string root)
    {
        ArgumentNullException.ThrowIfNull(code);
        ArgumentNullException.ThrowIfNull(root);
        static DocumentException Bad(string reason) => new("pairing code", reason);
        bool ok;
        try
        {
            ok = Origins.PlainHttpAllowed(code.Verify);
        }
        catch (DocumentException)
        {
            ok = false;
        }

        if (!ok)
        {
            throw Bad(Text.Format($"verify \"{Text.Clip(code.Verify, 100)}\" is not an HTTPS address"));
        }

        if (code.VerifyComplete.Length > 0)
        {
            var same = false;
            try
            {
                same = Origins.OriginOf(code.VerifyComplete) == Origins.OriginOf(code.Verify)
                    && Uri.TryCreate(code.VerifyComplete, UriKind.Absolute, out var u)
                    && AlphaNumeric(u.Query).Contains(AlphaNumeric(code.Code), StringComparison.Ordinal);
            }
            catch (DocumentException)
            {
                // not an address: it is not the same
            }

            if (!same)
            {
                throw Bad("verify_complete is not verify's address with the code in it");
            }
        }

        if (Uri.TryCreate(code.Poll, UriKind.RelativeOrAbsolute, out var poll))
        {
            if (poll.IsAbsoluteUri)
            {
                bool onOrigin;
                try
                {
                    onOrigin = Origins.OriginOf(code.Poll) == Origins.OriginOf(root);
                }
                catch (DocumentException)
                {
                    onOrigin = false;
                }

                if (!onOrigin)
                {
                    throw Bad("the poll address is not on the server's origin");
                }
            }
        }
        else
        {
            throw Bad("the poll address is not an address");
        }

        if (code.Expires is < 1 or > 600 || code.Interval is < 1 or > 60)
        {
            throw Bad("expires is 1 to 600 seconds, interval 1 to 60");
        }
    }

    private static string AlphaNumeric(string text) =>
        new(text.ToUpperInvariant().Where(c => c is (>= '0' and <= '9') or (>= 'A' and <= 'Z')).ToArray());

    /// <summary>
    /// Reads an invitation's link (SPEC.md § 5.5): the server's origin, the invitation's code, and the fingerprint
    /// of its key when no CA vouches for its certificate (a client pins that one, without asking the user to compare).
    /// </summary>
    /// <exception cref="DocumentException">It is not an invitation's link.</exception>
    public static InvitationLink ParseInvitationLink(string link)
    {
        ArgumentNullException.ThrowIfNull(link);
        static DocumentException Bad(string reason) => new("invitation link", reason);
        bool ok;
        try
        {
            ok = Origins.PlainHttpAllowed(link);
        }
        catch (DocumentException)
        {
            ok = false;
        }

        if (!ok || !Uri.TryCreate(link, UriKind.Absolute, out var u))
        {
            throw Bad("an invitation's link is an HTTPS address");
        }

        var codes = new List<string>();
        var spkis = new List<string>();
        foreach (var pair in u.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var eq = pair.IndexOf('=', StringComparison.Ordinal);
            var name = Uri.UnescapeDataString((eq < 0 ? pair : pair[..eq]).Replace('+', ' '));
            var value = eq < 0 ? string.Empty : Uri.UnescapeDataString(pair[(eq + 1)..].Replace('+', ' '));
            if (name == "invitation")
            {
                codes.Add(value);
            }
            else if (name == "spki")
            {
                spkis.Add(value);
            }
        }

        if (codes.Count != 1 || spkis.Count > 1)
        {
            throw Bad("an invitation's link carries one invitation code");
        }

        var code = codes[0].Trim().ToUpperInvariant();
        var symbols = code.Replace("-", string.Empty, StringComparison.Ordinal).Length;
        if (symbols is < 16 or > 32)
        {
            throw Bad("an invitation's code is 16 to 32 symbols");
        }

        string? spki = null;
        if (spkis.Count == 1)
        {
            spki = spkis[0].ToLowerInvariant();
            if (!Vocabulary.IsLowerSha256(spki))
            {
                throw Bad("spki is the server key's SHA-256, hex");
            }
        }

        return new InvitationLink(u.Scheme + "://" + u.Authority + "/", code, spki);
    }
}

/// <summary>What an invitation's link carries (SPEC.md § 5.5).</summary>
/// <param name="Url">The server's origin.</param>
/// <param name="Code">The invitation's code, upper case.</param>
/// <param name="Spki">The fingerprint of the server's key (SHA-256, hex), or <c>null</c> when the link names none.</param>
public sealed record InvitationLink(string Url, string Code, string? Spki)
{
    // The code redeems the invitation: it is kept out of logs and debugger output.
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append(System.Globalization.CultureInfo.InvariantCulture, $"Url = {Url}, Code = ***, Spki = {Spki}");
        return true;
    }
}
