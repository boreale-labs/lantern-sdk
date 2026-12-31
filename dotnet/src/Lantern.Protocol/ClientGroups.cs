// SPDX-License-Identifier: MIT

using System.Text.Json.Nodes;

namespace Lantern;

// One account's devices together (SPEC.md § 28): GroupKey and GroupRules seal what is sent and read what comes.
public sealed partial class LanternClient
{
    private static string GroupPath(string homebrew, bool everyDevice = true)
    {
        ArgumentNullException.ThrowIfNull(homebrew);
        return Vocabulary.IsHomebrewId(homebrew)
            ? "/groups/" + Origins.Quote(homebrew) + (everyDevice ? string.Empty : "/devices/current")
            : throw new DocumentException("homebrew", "a group is named by its homebrew's id");
    }

    private async Task NeedsGroupsAsync(CancellationToken cancellationToken)
    {
        if (!await OffersAsync("groups", cancellationToken).ConfigureAwait(false)) // L-28-2
        {
            throw new DocumentException("groups", "the server does not offer this account its devices' groups");
        }
    }

    /// <summary>
    /// Sends what changed of this device's documents and takes the others' (scope <c>groups</c>). Not before its user turned
    /// it on for this server (L-28-3); <paramref name="since"/> is what an earlier answer gave. An error says whether the
    /// service is withdrawn or the server out of reach: <see cref="GroupRules.ReadAnswer"/>.
    /// </summary>
    /// <exception cref="DocumentException">The server does not offer it, or a document is not a sealed one: nothing was sent.</exception>
    public async Task<GroupExchange> GroupExchangeAsync(
        string homebrew, IReadOnlyList<SealedDocument>? documents = null, string? since = null, CancellationToken cancellationToken = default)
    {
        var path = GroupPath(homebrew);
        documents ??= [];
        await NeedsGroupsAsync(cancellationToken).ConfigureAwait(false);
        if (documents.Count > GroupRules.NamesLimit || documents.Select(d => d.Name).Distinct(StringComparer.Ordinal).Count() != documents.Count)
        {
            throw new DocumentException("documents", Text.Format($"an exchange sends at most {GroupRules.NamesLimit} documents, each name once"));
        }

        // Nothing in clear leaves (L-28-9)
        if (documents.Any(d => !GroupRules.IsName(d.Name) || d.Seq is < 1 or > GroupRules.SeqLimit
            || d.Sealed.Length > GroupRules.SealedLimit || GroupRules.KeyIdOf(d.Sealed.Span) is null))
        {
            throw new DocumentException("documents", "not a sealed document of a group (GroupKey.Seal)");
        }

        var body = new JsonObject { ["schema"] = Documents.Schema, ["documents"] = new JsonArray([.. documents.Select(d => (JsonNode)d.ToJson())]) };
        if (since is not null)
        {
            body["since"] = since;
        }

        return await GetAsync(new Call("group exchange", path) { Method = "POST", Body = Json(body), JsonBody = true }, GroupExchange.FromJson, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Erases what this device keeps in the group, as when its user turns the service off (L-28-38).</summary>
    public async Task GroupLeaveAsync(string homebrew, CancellationToken cancellationToken = default)
    {
        var path = GroupPath(homebrew, everyDevice: false);
        await NeedsGroupsAsync(cancellationToken).ConfigureAwait(false);
        await AdminDeleteAsync("group", path, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Erases what every device of the account keeps in the group.</summary>
    public async Task GroupEraseAsync(string homebrew, CancellationToken cancellationToken = default)
    {
        var path = GroupPath(homebrew);
        await NeedsGroupsAsync(cancellationToken).ConfigureAwait(false);
        await AdminDeleteAsync("group", path, null, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Whether the server takes a device that keeps nothing in a group yet (L-28-5).</summary>
    public async Task<bool> GroupsOpenAsync(CancellationToken cancellationToken = default) =>
        await OffersAsync("groups", cancellationToken).ConfigureAwait(false) && Hello?.Limits?.GroupsNew != false;
}
