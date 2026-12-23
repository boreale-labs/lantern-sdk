// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;

namespace Lantern.Server;

/// <summary>
/// Messages whose readers were chosen by the telemetry they share for it (SPEC.md § 5.9, § 5.10): the server's own pages
/// choose, each message says so, and whoever stops is chosen no more.
/// </summary>
/// <remarks>The turn of telemetry is always taken before that of messages, never while the latter is held.</remarks>
public sealed partial class LanternServer
{
    /// <summary>The most consoles a message names, the most its document may.</summary>
    private const int TargetsMost = 64;

    /// <summary>A console that may be chosen no more: the messages that were for it say so no longer (L-5.9-51). Called in telemetry's turn.</summary>
    private async Task UnchosenAsync(StoredTelemetry entry, CancellationToken ct)
    {
        if (_messages is { } store)
        {
            await _messagesLock.RunAsync(async () =>
            {
                await store.UntargetAsync(entry.Key, ct).ConfigureAwait(false);
                return 0;
            }).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Takes out of the messages of an account, or of everyone's (<c>null</c>), the consoles whose telemetry is to go by itself:
    /// before the messages' turn is taken.
    /// </summary>
    private Task SettleTargetsAsync(string? user, CancellationToken ct) => _telemetry?.SettleAsync(user, ct) ?? Task.CompletedTask;

    /// <summary>The consoles a message names: each once, whichever of its apps it was chosen by; <c>null</c> without any.</summary>
    private static IReadOnlyList<MessageTarget>? TargetsFor(IReadOnlyList<StoredTarget>? targets) => targets is null or { Count: 0 }
        ? null
        : [.. targets.DistinctBy(t => t.Console).Take(TargetsMost).Select(t => new MessageTarget { Console = t.Console, Device = t.Device })];

    /// <summary>
    /// Writes to the accounts of the consoles chosen by their telemetry, as <see cref="WriteMessageAsync"/> does, for an
    /// application's own pages: one message for each account, by name, that says it was chosen and for which consoles
    /// (L-5.9-48). <paramref name="message"/> has no <see cref="AdminMessageCreate.User"/>,
    /// <see cref="AdminMessageCreate.Everyone"/> nor <see cref="AdminMessageCreate.ReplyTo"/>.
    /// </summary>
    /// <remarks>
    /// <paramref name="consoles"/> are entries that <see cref="TelemetryRecords.EntriesAsync"/> gave for the use
    /// <c>messages</c>: that use is the only agreement to be chosen. One that stopped it since, or agreed anew, is left out, and
    /// an account with none left gets nothing (L-5.9-51): compare what is given back with what was asked. The same
    /// <see cref="AdminMessageCreate.ClientId"/> again gives the same messages, and writes those that a failure kept from being
    /// written.
    /// </remarks>
    /// <exception cref="ArgumentException">The message says whom it is for.</exception>
    /// <exception cref="InvalidOperationException">The server has no <see cref="ServerOptions.Telemetry"/>.</exception>
    /// <exception cref="ServerProblemException">What the route would answer.</exception>
    public async Task<IReadOnlyList<StoredMessage>> WriteToConsolesAsync(
        AdminMessageCreate message, IEnumerable<StoredTelemetry> consoles, string by = "", CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(consoles);
        ArgumentNullException.ThrowIfNull(by);
        MessagesOf();
        var telemetry = _telemetry ?? throw new InvalidOperationException("Choosing consoles needs ServerOptions.Telemetry.");
        if (message.User is not null || message.Everyone is not null || message.ReplyTo is not null)
        {
            throw new ArgumentException("It is for the accounts of the consoles: no User, Everyone nor ReplyTo.", nameof(message));
        }

        if (!MessageRules.ClientIdOk(message.ClientId))
        {
            throw ServerProblemException.BadRequest("client_id is 16 to 64 letters, digits, _ and -, drawn for this message.");
        }

        using var work = _underway.Begin();
        var written = new List<StoredMessage>();
        foreach (var asked in consoles.GroupBy(e => e.Key.User, StringComparer.Ordinal).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var user = asked.Key;
            var mine = message.ToJson();
            mine["user"] = user;
            mine["client_id"] = Digests.Sha256Hex(Encoding.UTF8.GetBytes(message.ClientId + "\n" + user)); // one of its own for each account
            var document = JsonSerializer.SerializeToElement(mine);
            var done = await telemetry.ChoosingAsync<(StoredMessage Kept, bool Made, IReadOnlyList<string> To)?>(
                user,
                [.. asked],
                async chosen => chosen.Count == 0 || await PairingGate().Auth.Accounts.AccountAsync(user, cancellationToken).ConfigureAwait(false) is null
                    ? null
                    : await KeepAsServerAsync(
                        document, by, [.. chosen.Select(e => new StoredTarget(e.Key.Console, e.Key.Homebrew, e.Device))], cancellationToken).ConfigureAwait(false),
                cancellationToken).ConfigureAwait(false);
            if (done is not { } one)
            {
                continue;
            }

            if (one.Made)
            {
                await MessageEventAsync(one.To, one.Kept, cancellationToken).ConfigureAwait(false); // once telemetry's turn is over
            }

            written.Add(one.Kept);
        }

        return written;
    }
}
