// SPDX-License-Identifier: MIT

using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Lantern.Server;

/// <summary>
/// A text of the server's own: one string, in the server's <see cref="ServerOptions.Language"/>, or one by language
/// (<c>{"en": …, "fr": …}</c>), of which a caller gets the best it accepts (L-2.2-1). A <see cref="string"/> is one.
/// </summary>
public sealed class ServerText
{
    private readonly string? _text;
    private readonly IReadOnlyList<KeyValuePair<string, string>> _byLanguage = [];

    /// <summary>One text, in the server's language.</summary>
    public ServerText(string text) => _text = text ?? throw new ArgumentNullException(nameof(text));

    /// <summary>A text by language tag; the first stands in where nothing better fits.</summary>
    /// <exception cref="ArgumentException">There is none.</exception>
    public ServerText(IEnumerable<KeyValuePair<string, string>> byLanguage)
    {
        ArgumentNullException.ThrowIfNull(byLanguage);
        _byLanguage = [.. byLanguage];
        if (_byLanguage.Count == 0)
        {
            throw new ArgumentException("a text by language has one language at least", nameof(byLanguage));
        }
    }

    /// <summary>A string as a text in the server's language.</summary>
    public static implicit operator ServerText(string text) => new(text);

    /// <summary>A string as a text in the server's language.</summary>
    public static ServerText FromString(string text) => new(text);

    /// <summary>Whether there is nothing to say.</summary>
    internal bool IsEmpty => _text is { Length: 0 };

    /// <summary>Every text it holds.</summary>
    internal IEnumerable<string> All => _text is not null ? [_text] : _byLanguage.Select(t => t.Value);

    /// <summary>
    /// The language the text is given in to a caller that accepts <paramref name="wanted"/>, the best first: one it
    /// has, the same tag or the same first part (<c>fr</c> for <c>fr-CA</c>), else English, else
    /// <paramref name="fallback"/>, else its first.
    /// </summary>
    internal string LanguageFor(IEnumerable<string> wanted, string fallback)
    {
        if (_text is not null)
        {
            return fallback;
        }

        foreach (var tag in wanted)
        {
            var found = _byLanguage.FirstOrDefault(t => t.Key.Equals(tag, StringComparison.OrdinalIgnoreCase)).Key
                ?? _byLanguage.FirstOrDefault(t => Primary(t.Key).Equals(Primary(tag), StringComparison.OrdinalIgnoreCase)).Key;
            if (found is not null)
            {
                return found;
            }
        }

        return new[] { "en", fallback }.FirstOrDefault(tag => _byLanguage.Any(t => t.Key == tag)) ?? _byLanguage[0].Key;
    }

    /// <summary>The text in <paramref name="language"/>, or its first when it lacks it.</summary>
    internal string In(string language) =>
        _text ?? _byLanguage.FirstOrDefault(t => t.Key == language).Value ?? _byLanguage[0].Value;

    /// <summary>The text as it is kept: a string, or an object by language.</summary>
    internal JsonNode ToJson() =>
        _text is not null ? JsonValue.Create(_text) : new JsonObject(_byLanguage.Select(t => KeyValuePair.Create(t.Key, (JsonNode?)t.Value)));

    /// <summary>One read again from <see cref="ToJson"/>'s.</summary>
    internal static ServerText FromJson(JsonElement data) => data.ValueKind == JsonValueKind.Object
        ? new(data.EnumerateObject().Select(t => KeyValuePair.Create(t.Name, t.Value.GetString() ?? string.Empty)))
        : new(data.GetString() ?? string.Empty);

    private static string Primary(string tag) => tag.Split('-')[0];
}

/// <summary>
/// What a server says of itself in its handshake (SPEC.md § 4.2, <c>about</c>): who provides it, a text, an icon, its
/// website and the page where a person signs in to their account. It is public, with or without a token (L-4.2-11):
/// put in it only what the server's owner chose to publish (L-4.2-12).
/// </summary>
public sealed record ServerAbout
{
    /// <summary>Who provides the server, 512 bytes at most.</summary>
    public string? Provider { get; init; }

    /// <summary>What it is, 4096 bytes at most in each language.</summary>
    public ServerText? Text { get; init; }

    /// <summary>
    /// The bytes of its icon: a PNG or a JPEG, not animated, square, of 64 to 512 pixels a side and 256 KiB at most
    /// (L-4.2-13).
    /// </summary>
    public ReadOnlyMemory<byte> Icon { get; init; }

    /// <summary>Its website, over HTTPS.</summary>
    public string? Website { get; init; }

    /// <summary>The page where a person signs in to their account, over HTTPS.</summary>
    public string? AccountUrl { get; init; }

    /// <summary>What SPEC.md § 4.2 does not allow in it, as (name, rule), or <c>null</c>.</summary>
    internal (string Name, string Rule)? Problem
    {
        get
        {
            if (Provider is not null && !LineOk(Provider, Limits.MaxName))
            {
                return ("about.provider", Lantern.Text.Format($"{Limits.MaxName} bytes at most, not blank, without control characters"));
            }

            if (Text is not null && Text.All.Any(t => string.IsNullOrEmpty(t) || Lantern.Text.Printable(t, Limits.MaxString) != t))
            {
                return ("about.text", Lantern.Text.Format($"{Limits.MaxString} bytes at most in each language, without control characters"));
            }

            if (Website is not null && !HttpsOk(Website))
            {
                return ("about.website", "an HTTPS address");
            }

            if (AccountUrl is not null && !HttpsOk(AccountUrl))
            {
                return ("about.account_url", "an HTTPS address");
            }

            if (!Icon.IsEmpty && (IconDocument(string.Empty) is not { } icon || ServerIcons.Check(icon, Icon.Span) != IconProblem.None))
            {
                return ("about.icon", Lantern.Text.Format(
                    $"a PNG or a JPEG, not animated, square, of {ServerIcons.MinSide} to {ServerIcons.MaxSide} pixels a side and {ServerIcons.MaxSize} bytes at most"));
            }

            return null;
        }
    }

    /// <summary>One line of text of <paramref name="limit"/> bytes at most, not blank, without control characters.</summary>
    internal static bool LineOk(string text, int limit) =>
        !string.IsNullOrWhiteSpace(text) && !text.Contains('\n', StringComparison.Ordinal) && Lantern.Text.Printable(text, limit) == text;

    private static bool HttpsOk(string url) =>
        Encoding.UTF8.GetByteCount(url) <= Limits.MaxString && Uri.TryCreate(url, UriKind.Absolute, out var parsed)
        && parsed.Scheme == Uri.UriSchemeHttps && parsed.Host.Length > 0 && parsed.UserInfo.Length == 0;

    /// <summary><c>about.icon</c>, at the address <paramref name="url"/>; <c>null</c> without an icon.</summary>
    internal ServerIcon? IconDocument(string url) => ServerIcons.Shape(Icon.Span) is { } shape
        ? new ServerIcon { Url = url, Sha256 = Digests.Sha256Hex(Icon.Span), Type = shape.Type, Width = shape.Width, Size = Icon.Length }
        : null;

    /// <summary>The handshake's <c>about</c>, its text in <paramref name="language"/>, its icon as <paramref name="icon"/> says.</summary>
    internal About Document(ServerIcon? icon, string language) => new()
    {
        Provider = Provider,
        Text = Text?.In(language),
        Icon = icon,
        Website = Website is null ? null : new Website { Url = Website, External = true },
        AccountUrl = AccountUrl,
    };
}
