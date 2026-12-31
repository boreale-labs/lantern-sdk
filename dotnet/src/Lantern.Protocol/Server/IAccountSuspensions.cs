// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>
/// What a store of accounts also implements, beside <see cref="IAccountAdmin"/>, to keep why an account is suspended
/// (SPEC.md § 5.11). It is optional: without it an account is still frozen and thawed, and the administration API refuses a
/// reason, a date or closed messages rather than drop them. <see cref="MemoryAccounts"/> implements it. Such a store's
/// <see cref="IAccountAdmin.UpdateUserAsync"/> erases the suspension when it is given <c>frozen</c> (L-5.11-13), and leaves
/// it when it is not.
/// </summary>
public interface IAccountSuspensions
{
    /// <summary>
    /// Freezes the account with <paramref name="suspension"/>, which replaces the one it had, and gives it
    /// <paramref name="scopes"/> (when given); <c>null</c> for an unknown name.
    /// </summary>
    ValueTask<AccountInfo?> SuspendUserAsync(string name, KeptSuspension suspension, IReadOnlyList<string>? scopes = null, CancellationToken cancellationToken = default);
}
