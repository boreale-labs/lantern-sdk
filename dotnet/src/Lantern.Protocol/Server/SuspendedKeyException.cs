// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// An approval of a device whose key is suspended (SPEC.md § 5.11, L-5.11-11): nothing is issued. The API answers it
/// <c>409</c> <c>conflict</c>.
/// </summary>
public sealed class SuspendedKeyException : ServerProblemException
{
    /// <summary>The refusal.</summary>
    public SuspendedKeyException()
        : base(409, "conflict", "This device is suspended.")
    {
    }
}
