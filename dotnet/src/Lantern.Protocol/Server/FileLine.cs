// SPDX-License-Identifier: MIT

namespace Lantern.Server;

/// <summary>Who asks for a file (<see cref="IFileLine"/>).</summary>
/// <param name="Key">Names its device, and holds no address nor token: it can be kept, and given to <see cref="LanternServer.TurnCame"/>.</param>
/// <param name="Account">Whose places are served in turn (L-25.3-3), <c>null</c> for an anonymous caller.</param>
/// <param name="DeviceId">The paired device's id, <c>null</c> for an anonymous caller.</param>
/// <param name="Address">The caller's network address, as <see cref="PaceQuery"/>'s.</param>
public sealed record LineCaller(string Key, string? Account, string? DeviceId, string? Address);

/// <summary>What it asks for.</summary>
/// <param name="Sha256">The file's SHA-256, lower-case hex.</param>
/// <param name="Size">Its size.</param>
/// <param name="Length">How many of its bytes are to be sent.</param>
/// <param name="CanWait">Whether its client can wait.</param>
public sealed record LineFile(string Sha256, long Size, long Length, bool CanWait);

/// <summary>
/// An application's line for the files (SPEC.md § 25, <see cref="ServerOptions.Queue"/>). A server whose bytes are too few for
/// all who want them serves some at a good speed, while the others wait and are told where they stand. Who waits, for how long
/// and who goes first are the application's: the server decides nothing. It asks before it sends the bytes of an app or of a
/// homebrew, says what it was told, and is told by <see cref="LanternServer.TurnCame"/> that a turn has come.
/// </summary>
/// <remarks>
/// What the application sees to:
/// <list type="bullet">
/// <item>A device has one place, whatever it opens: <see cref="LineCaller.Key"/> names it (L-25.3-1).</item>
/// <item><see cref="LineFile.CanWait"/> is false for a client older than the line. It takes its place like another, but is
/// never told: the bytes are sent, and holding them back until its turn is the application's, around the answer's body, as for
/// the pace (L-25.1-5, <see cref="Pacer"/>). So is knowing when an answer ended.</item>
/// <item>An answer that began goes on to its end (L-25.1-6). <c>keep</c> holds a place whose device is silent, and a
/// maintenance does not count in it (L-25.3-4, L-25.3-6): <see cref="LanternServer.Maintenance"/> says when there is one.</item>
/// <item>Nothing of the others is told but <c>position</c> and <c>wait</c> (L-25.1-9, L-25.4-5). <c>passes</c> is the
/// account's own.</item>
/// </list>
/// A <see cref="ServerProblemException"/> it throws is the answer. When <see cref="PlaceAsync"/> fails otherwise, the failure goes
/// to <see cref="ServerOptions.OnError"/> and the file is sent. It is called from several threads.
/// </remarks>
public interface IFileLine
{
    /// <summary>Asked when a device wants the bytes of a file, which takes a place when it has to wait: <c>null</c> when they are sent now.</summary>
    Task<QueuePlace?> PlaceAsync(LineCaller caller, LineFile file, CancellationToken cancellationToken);

    /// <summary>Where a device stands. It takes no place, and keeps the one it has (L-25.2-2).</summary>
    Task<QueuePlace> LookAsync(LineCaller caller, CancellationToken cancellationToken);

    /// <summary>Gives its place or its turn back, if it has one.</summary>
    Task LeaveAsync(LineCaller caller, CancellationToken cancellationToken);

    /// <summary>
    /// Has its place go before the others, for one of its account's passes, and none when it does already (L-25.4-1);
    /// <c>null</c> when it has no place, when its turn has come, or when no pass is left.
    /// </summary>
    Task<QueuePlace?> UsePassAsync(LineCaller caller, CancellationToken cancellationToken);
}
