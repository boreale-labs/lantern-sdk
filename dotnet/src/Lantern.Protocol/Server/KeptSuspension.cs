// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// Why an access is suspended and until when (SPEC.md § 5.11), as its account (<see cref="AccountInfo.Suspension"/>) or its
/// device (<see cref="TokenRecord.Suspension"/>) keeps it.
/// </summary>
public sealed record KeptSuspension
{
    /// <summary>
    /// What the person who runs the server wrote for the one suspended to read, never a private note (L-5.11-2): plain text of
    /// 512 bytes of UTF-8 at most, a line feed its only control character.
    /// </summary>
    public string? Reason { get; init; }

    /// <summary>The language <see cref="Reason"/> is in, a tag such as <c>en</c>.</summary>
    public string? Language { get; init; }

    /// <summary>When the server lifts the suspension by itself, Unix seconds; <c>null</c> until someone does.</summary>
    public long? Until { get; init; }

    /// <summary>Whether the messages stay open to the one suspended (L-5.11-8).</summary>
    public bool Messages { get; init; } = true;

    /// <summary>Whether <see cref="Until"/> has passed at <paramref name="now"/> (Unix seconds): the suspension is lifted then (L-5.11-4).</summary>
    public bool Over(long now) => Until <= now;
}
