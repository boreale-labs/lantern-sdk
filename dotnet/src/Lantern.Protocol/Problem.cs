// SPDX-License-Identifier: MIT

using System.Globalization;

namespace Lantern;

/// <summary>The kind of an error answer: its status, and for a 401 or a 403 its code (SPEC.md § 12).</summary>
public enum ProblemKind
{
    /// <summary>400, 405 and 416.</summary>
    BadRequest,

    /// <summary>401: no token where one is needed, or one the server does not take.</summary>
    Unauthorized,

    /// <summary>401 <c>signature_required</c>: the token is bound to a key, or the server takes only bound tokens.</summary>
    SignatureRequired,

    /// <summary>401 <c>signature_invalid</c>: not the token's key, or not the form of SPEC.md § 5.4.</summary>
    SignatureInvalid,

    /// <summary>401 <c>signature_expired</c>: <c>created</c> was outside the server's window.</summary>
    SignatureExpired,

    /// <summary>401 <c>signature_replayed</c>: a nonce the server saw.</summary>
    SignatureReplayed,

    /// <summary>403: a scope missing.</summary>
    Forbidden,

    /// <summary>403 <c>account_frozen</c>: the account may do nothing for now.</summary>
    AccountFrozen,

    /// <summary>404.</summary>
    NotFound,

    /// <summary>409.</summary>
    Conflict,

    /// <summary>410: an expired cursor or <c>since</c> token, a pairing, a file id.</summary>
    Gone,

    /// <summary>412: a sync write whose <c>If-Match</c> is not the collection's (SPEC.md § 20.4).</summary>
    PreconditionFailed,

    /// <summary>413.</summary>
    TooLarge,

    /// <summary>422: <c>unsupported_schema</c> or <c>digest_mismatch</c>.</summary>
    Unprocessable,

    /// <summary>429: wait <c>retry_after</c> seconds.</summary>
    SlowDown,

    /// <summary>500, or another 5xx.</summary>
    ServerError,

    /// <summary>503: scanning; <c>retry_after</c> says when to come back.</summary>
    Unavailable,

    /// <summary>Any other status.</summary>
    Other,

    /// <summary>
    /// 503 <c>maintenance</c> (SPEC.md § 4.4): what was asked waits for the end of the server's
    /// <see cref="ProblemException.Maintenance"/>. It is no failure, and not shown as one: keep the token, the pinned key, the
    /// queue and the library kept (L-4.4-15).
    /// </summary>
    InMaintenance,

    /// <summary>
    /// 503 <c>queued</c> (SPEC.md § 25): the file waits for its turn, and <see cref="ProblemException.Queue"/> says where this
    /// device stands. It is no failure, and not shown as one (L-25.5-1). A client with a <see cref="ClientOptions.OnQueue"/> waits
    /// by itself, and throws it only when that says to stop.
    /// </summary>
    Queued,

    /// <summary>
    /// 403 <c>agreement_required</c> (SPEC.md § 5.10): a pairing without what the server requires, or a device that no longer
    /// meets it. <see cref="ProblemException.Asks"/> is what the server asks for. An app that gets it calls nothing of that
    /// server but the handshake, the account's routes (§ 5.8) and telemetry, says which choice the server requires and where to
    /// agree again, and does not ask by itself (L-5.10-80).
    /// </summary>
    AgreementRequired,
}

/// <summary>
/// A server's error answer (SPEC.md § 12), by status. A server's answer becomes the <see cref="ProblemKind"/>
/// of its status (<c>NotFound</c> for 404, <c>Gone</c> for 410…), whatever its <c>code</c>: a code this library
/// does not know is read by its status alone, as SPEC.md § 12 asks. <see cref="Code"/> is then <c>null</c>;
/// <see cref="Problem"/> keeps the document as the server sent it.
/// </summary>
public sealed class ProblemException : LanternException
{
    private const int DetailLimit = 512;
    private const int ProblemLimit = 1 << 16;

    /// <summary>Makes the error for an answer.</summary>
    public ProblemException(int status, ProblemKind kind, Problem? problem = null, string? code = null, string? detail = null, long? retryAfter = null)
        : base(Describe(status, code, detail))
    {
        Status = status;
        Kind = kind;
        Problem = problem;
        Code = code;
        Detail = detail;
        RetryAfter = retryAfter;
    }

    /// <summary>The HTTP status.</summary>
    public int Status { get; }

    /// <summary>Its kind.</summary>
    public ProblemKind Kind { get; }

    /// <summary>The problem document, when the body was one.</summary>
    public Problem? Problem { get; }

    /// <summary>The <c>code</c>, when this library knows it (otherwise act on the status).</summary>
    public string? Code { get; }

    /// <summary><c>detail</c> for people: bounded, without control characters.</summary>
    public string? Detail { get; }

    /// <summary><c>Retry-After</c>, in seconds, when the server said.</summary>
    public long? RetryAfter { get; }

    /// <summary>
    /// The server's maintenance, always there for <see cref="ProblemKind.InMaintenance"/>, as <see cref="RetryAfter"/> is: in how
    /// many seconds the client asks again. A client that knows of a maintenance throws it without asking the server
    /// (L-4.4-16).
    /// </summary>
    public Maintenance? Maintenance { get; private init; }

    /// <summary>Where this device stands in the line for files, always there for <see cref="ProblemKind.Queued"/>: it waits.</summary>
    public QueuePlace? Queue { get; private init; }

    /// <summary>
    /// What the server asks for, for <see cref="ProblemKind.AgreementRequired"/>, as its handshake gives it
    /// (<see cref="AsksRules.Read(Lantern.Asks?)"/> reads it); <c>null</c> when the answer had none.
    /// </summary>
    public Asks? Asks => Kind == ProblemKind.AgreementRequired ? Problem?.Asks : null;

    /// <summary>Whether the application chose not to wait for its turn, rather than the server having said it.</summary>
    internal bool Left { get; private init; }

    /// <summary>What the server said of its pace (<c>Lantern-Pace</c>, SPEC.md § 6.7), when it did.</summary>
    public Pace? Pace { get; private init; }

    /// <summary>Whether this is one of the signature refusals of SPEC.md § 5.4.</summary>
    public bool IsSignature => Kind is ProblemKind.SignatureRequired or ProblemKind.SignatureInvalid
        or ProblemKind.SignatureExpired or ProblemKind.SignatureReplayed;

    /// <summary>
    /// The error for an answer: its kind by status, its problem document when the body is one (an unreadable
    /// body still gives the status). <paramref name="retryAfter"/> is the value of the <c>Retry-After</c> header, <paramref name="pace"/> that of <c>Lantern-Pace</c>,
    /// <paramref name="date"/> that of <c>Date</c>, which a maintenance's <c>end</c> is read by.
    /// </summary>
    public static ProblemException From(int status, ReadOnlySpan<byte> body, string? retryAfter = null, string? pace = null, string? date = null)
    {
        Problem? problem;
        try
        {
            problem = Lantern.Problem.FromJson(LanternJson.Load(body, new LoadOptions { Limit = ProblemLimit, Where = "problem" }), "problem");
        }
        catch (DocumentException)
        {
            problem = null;
        }

        var rawCode = problem?.Code;
        var code = rawCode is not null && Vocabulary.ErrorCodes.Contains(rawCode) ? rawCode : null;
        if (status == 503 && problem is not null && code == "maintenance")
        {
            var now = (date is null ? null : LanternClient.ParseHttpDate(date)) ?? (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() / 1000.0);
            var said = MaintenanceRules.Read(problem.Maintenance, now);
            return InMaintenance(problem, said is { Active: true } ? said : MaintenanceRules.Read(new Maintenance { Active = true, Retry = Seconds(retryAfter) }, now)!);
        }

        var text = problem?.Detail ?? problem?.Title;
        if (status == 503 && code == "queued")
        {
            var place = QueueRules.ReadQueued(problem!.Queue, Seconds(retryAfter));
            return new ProblemException(
                status, ProblemKind.Queued, problem, code, string.IsNullOrEmpty(text) ? null : Text.Printable(text, DetailLimit), place.Retry)
            {
                Queue = place,
                Pace = Transfers.ReadPace(pace),
            };
        }

        return new ProblemException(
            status,
            KindOf(status, rawCode),
            problem,
            code,
            string.IsNullOrEmpty(text) ? null : Text.Printable(text, DetailLimit),
            Seconds(retryAfter))
        {
            Pace = Transfers.ReadPace(pace),
        };
    }

    /// <summary>The error of a maintenance under way, as <see cref="MaintenanceRules.Read"/> gave it.</summary>
    internal static ProblemException InMaintenance(Problem problem, Maintenance said)
    {
        var text = problem.Detail ?? problem.Title;
        return new ProblemException(
            503, ProblemKind.InMaintenance, problem, "maintenance", string.IsNullOrEmpty(text) ? null : Text.Printable(text, DetailLimit), said.Retry)
        {
            Maintenance = said,
        };
    }

    /// <summary>The error of a file whose application chose not to wait for its turn, without asking the server.</summary>
    internal static ProblemException GivenUp(QueuePlace place)
    {
        const string Title = "Waiting for its turn";
        var problem = new Problem
        {
            Schema = Documents.Schema,
            Type = "https://lantern.boreale.dev/errors/queued",
            Title = Title,
            Status = 503,
            Code = "queued",
            Queue = place,
        };
        return new ProblemException(503, ProblemKind.Queued, problem, "queued", Title, place.Retry) { Queue = place, Left = true };
    }

    private static string Describe(int status, string? code, string? detail)
    {
        var head = string.Create(CultureInfo.InvariantCulture, $"{status} {code ?? "error"}");
        return detail is null ? head : head + ": " + detail;
    }

    private static long? Seconds(string? value)
    {
        var text = value?.Trim();
        if (string.IsNullOrEmpty(text) || text.Length > 10 || !text.All(char.IsAsciiDigit))
        {
            return null;
        }

        return long.Parse(text, CultureInfo.InvariantCulture);
    }

    private static ProblemKind KindOf(int status, string? code) => (status, code) switch
    {
        (401, "signature_required") => ProblemKind.SignatureRequired,
        (401, "signature_invalid") => ProblemKind.SignatureInvalid,
        (401, "signature_expired") => ProblemKind.SignatureExpired,
        (401, "signature_replayed") => ProblemKind.SignatureReplayed,
        (401, _) => ProblemKind.Unauthorized,
        (403, "account_frozen") => ProblemKind.AccountFrozen,
        (403, "agreement_required") => ProblemKind.AgreementRequired,
        (403, _) => ProblemKind.Forbidden,
        (400 or 405 or 416, _) => ProblemKind.BadRequest,
        (404, _) => ProblemKind.NotFound,
        (409, _) => ProblemKind.Conflict,
        (410, _) => ProblemKind.Gone,
        (412, _) => ProblemKind.PreconditionFailed,
        (413, _) => ProblemKind.TooLarge,
        (422, _) => ProblemKind.Unprocessable,
        (429, _) => ProblemKind.SlowDown,
        (503, _) => ProblemKind.Unavailable,
        ( >= 500 and <= 599, _) => ProblemKind.ServerError,
        _ => ProblemKind.Other,
    };
}
