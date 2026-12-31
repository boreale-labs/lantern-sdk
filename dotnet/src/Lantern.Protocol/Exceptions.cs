// SPDX-License-Identifier: MIT

namespace Lantern;

/// <summary>A certificate this library cannot read (SPEC.md § 5.3).</summary>
public sealed class CertificateException : LanternException
{
    /// <summary>Makes the error.</summary>
    public CertificateException(string message)
        : base("certificate: " + message)
    {
    }
}

/// <summary>The connection failed before an answer was read, or the answer stopped coming.</summary>
public sealed class TransportException : LanternException
{
    /// <summary>Makes the error.</summary>
    public TransportException(string message, Exception? inner = null)
        : base("transport: " + message, inner)
    {
    }
}

/// <summary>
/// The server's key is not the one pinned at pairing (SPEC.md § 5.3): an alarm, never retried and never cured by
/// the client itself; only pairing again, by the user, replaces a pin.
/// </summary>
public sealed class PinMismatchException : LanternException
{
    /// <summary>Makes the error with the fingerprints (SHA-256, hex) of the key seen and of the one pinned.</summary>
    public PinMismatchException(string seen, string pinned)
        : base(Text.Format($"the server's key changed: {Spki.ShortFingerprint(seen) ?? string.Empty}, pinned {Spki.ShortFingerprint(pinned) ?? string.Empty}"))
    {
        Seen = seen;
        Pinned = pinned;
    }

    /// <summary>The fingerprint of the key the server showed.</summary>
    public string Seen { get; }

    /// <summary>The fingerprint that was pinned.</summary>
    public string Pinned { get; }
}

/// <summary>Plain HTTP to an address that is not a loopback one (SPEC.md § 2): refused before anything is sent.</summary>
public sealed class InsecureTransportException : LanternException
{
    /// <summary>Makes the error.</summary>
    public InsecureTransportException(string message)
        : base("insecure transport: " + message)
    {
    }
}

/// <summary>An answer the client does not take: a status or a type the protocol does not give, a redirect.</summary>
public sealed class UnexpectedResponseException : LanternException
{
    /// <summary>Makes the error, with the answer's status when there was one.</summary>
    public UnexpectedResponseException(string message, int? status = null)
        : base(message)
    {
        Status = status;
    }

    /// <summary>The HTTP status, when the error is about an answer.</summary>
    public int? Status { get; }
}

/// <summary>
/// A request a server refuses for its signature (SPEC.md § 5.4), with the code it answers: <c>signature_required</c>,
/// <c>signature_invalid</c>, <c>signature_expired</c> or <c>signature_replayed</c>.
/// </summary>
public sealed class SignatureRefusedException : LanternException
{
    /// <summary>Makes the error.</summary>
    public SignatureRefusedException(string code, string message)
        : base(code + ": " + message)
    {
        Code = code;
    }

    /// <summary>The problem code to answer with.</summary>
    public string Code { get; }
}

/// <summary>
/// The server's nonce cache holds as many live nonces as it may (SPEC.md § 5.4): this request is not taken, since no
/// nonce goes before its time. The server answers 429 <c>slow_down</c>; try again in a moment.
/// </summary>
public sealed class NonceCacheFullException : LanternException
{
    /// <summary>Makes the error.</summary>
    public NonceCacheFullException()
        : base("The nonce cache is full of live nonces.")
    {
    }
}

/// <summary>
/// A download that is not what its document says (its SHA-256 or its size, or a <c>Repr-Digest</c> that
/// contradicts the document): nothing of it may be installed.
/// </summary>
public sealed class IntegrityException : LanternException
{
    /// <summary>Makes the error.</summary>
    public IntegrityException(string message)
        : base("integrity: " + message)
    {
    }
}

/// <summary>
/// A homebrew the client refuses to install (SPEC.md § 8.2, Annex A): the platform has no profile for it, a path
/// lies outside the roots, or its manifest is not the one it names. Nothing of it is written.
/// </summary>
public sealed class RefusedHomebrewException : LanternException
{
    /// <summary>Makes the error.</summary>
    public RefusedHomebrewException(string message)
        : base("refused homebrew: " + message)
    {
    }
}

/// <summary>
/// An encrypted backup the client refuses to open or to make (SPEC.md § 9.4): another key, a header or a chunk
/// that was changed, moved or cut, or no last chunk.
/// </summary>
public sealed class RefusedBackupException : LanternException
{
    /// <summary>Makes the error.</summary>
    public RefusedBackupException(string message)
        : base("refused backup: " + message)
    {
    }
}

/// <summary>
/// Sync without its user's consent (SPEC.md § 20.1): nothing of it is read or written, and the application asks
/// first. Agreeing to one collection does not cover another (L-20.1-2).
/// </summary>
public sealed class ConsentRequiredException : LanternException
{
    /// <summary>Makes the error.</summary>
    public ConsentRequiredException(string message)
        : base("sync without the user's consent: " + message)
    {
    }
}

/// <summary>
/// No code was asked for, and nothing was sent (SPEC.md § 5.10, § 5.12): the server requires choices or services that its
/// user did not agree to (ask them first, <see cref="AsksRules.Plan(Asks?, IEnumerable{string}, IEnumerable{string}?)"/> and
/// <see cref="AsksRules.PlanServices(Asks?, IEnumerable{string}, IEnumerable{string}?)"/>), or one that this version does not
/// know (say that the app is older than what this server asks).
/// </summary>
public sealed class NotAgreedException : LanternException
{
    /// <summary>Makes the error: <paramref name="why"/> is <c>older</c> or <c>refused</c>.</summary>
    public NotAgreedException(string why)
        : base(why == "older"
            ? "this server requires a choice that this version does not know: update the app"
            : "this server requires choices that its user has not agreed to: ask before pairing")
    {
        Why = why;
    }

    /// <summary><c>older</c>, or <c>refused</c>.</summary>
    public string Why { get; }
}

/// <summary>
/// The generation a client kept is no longer the server's (SPEC.md § 20.3, L-20.3-2): the user's sync data was
/// deleted. The client dropped its copy of the state and turned sync off: ask the user again before it syncs.
/// </summary>
public sealed class GenerationChangedException : LanternException
{
    /// <summary>Makes the error.</summary>
    public GenerationChangedException(string kept, string now)
        : base(Text.Format($"the sync data was deleted on the server (generation {kept} is now {now}): sync is off until asked again"))
    {
        Kept = kept;
        Now = now;
    }

    /// <summary>The generation kept.</summary>
    public string Kept { get; }

    /// <summary>The server's now.</summary>
    public string Now { get; }
}

/// <summary>
/// An app whose <c>min_system</c> (SPEC.md § 6.1) is above the device's system version, and that was not downloaded:
/// its version is exact (the package states it) and nothing said to go on, or the user stopped it (L-6.1-9).
/// </summary>
public sealed class SystemTooOldException : LanternException
{
    /// <summary>Makes the error with what was said, both versions included.</summary>
    public SystemTooOldException(string says)
        : base("system too old: " + says)
    {
        Says = says;
    }

    /// <summary>What was said: <c>system 18.1.0 or later; this device has 17.0.2</c>.</summary>
    public string Says { get; }
}
