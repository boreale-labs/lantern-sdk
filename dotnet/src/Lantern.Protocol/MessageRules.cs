// SPDX-License-Identifier: MIT

using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What a message's text and <c>client_id</c> must be (SPEC.md § 5.9), for the client that sends and the server that takes.</summary>
internal static partial class MessageRules
{
    [GeneratedRegex("^[A-Za-z0-9_-]{16,64}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex ClientIdPattern();

    /// <summary>Whether <paramref name="id"/> is a <c>client_id</c>: 16 to 64 letters, digits, <c>_</c> and <c>-</c>.</summary>
    public static bool ClientIdOk(string id) => ClientIdPattern().IsMatch(id);

    /// <summary>Whether <paramref name="body"/> is a text: not blank, its only control character the line feed (L-5.9-6).</summary>
    public static bool BodyOk(string body) => !string.IsNullOrWhiteSpace(body) && !body.Any(c => char.IsControl(c) && c != '\n');
}
