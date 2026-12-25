// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Lantern;

/// <summary>What a permit states (SPEC.md § 27.1): whose key may read which list, of which server, from when until when.</summary>
/// <param name="Account">The same for the devices of one account, and says nothing else.</param>
/// <param name="Count">How many files the list has.</param>
/// <param name="Exp">When it ends, in Unix seconds.</param>
/// <param name="Iat">When it was made.</param>
/// <param name="Key">The 32 bytes of the device's public key.</param>
/// <param name="Root">The root of the tree over the list, in lower-case hex.</param>
/// <param name="Uid">The server's <c>uid</c>.</param>
public sealed record PermitPayload(string Account, long Count, long Exp, long Iat, ReadOnlyMemory<byte> Key, string Root, string Uid);

/// <summary>What a card states (SPEC.md § 27.5): that the peer <paramref name="Peer"/> of the server <paramref name="Uid"/> has the certificate <paramref name="Spki"/>.</summary>
/// <param name="Exp">When it ends, in Unix seconds.</param>
/// <param name="Iat">When it was made.</param>
/// <param name="Peer">The peer's <c>uid</c>.</param>
/// <param name="Spki">The fingerprint of its certificate.</param>
/// <param name="Uid">The server's <c>uid</c>.</param>
public sealed record CardPayload(long Exp, long Iat, string Peer, string Spki, string Uid);

/// <summary>
/// What a server took back (SPEC.md § 27.3): a permit made at that time or before opens nothing (of that device), or not that
/// file.
/// </summary>
/// <param name="Iat">When the list last changed, in Unix seconds.</param>
/// <param name="Keys">The <c>keyid</c> of each device, and when.</param>
/// <param name="Files">The SHA-256 of each file, and when.</param>
public sealed record Withdrawn(long Iat, IReadOnlyDictionary<string, long> Keys, IReadOnlyDictionary<string, long> Files)
{
    /// <summary>Whether <paramref name="permit"/> no longer opens the file <paramref name="sha256"/>.</summary>
    public bool Ends(PermitPayload permit, string sha256)
    {
        ArgumentNullException.ThrowIfNull(permit);
        ArgumentNullException.ThrowIfNull(sha256);
        return (Keys.TryGetValue(Signatures.KeyId(permit.Key.Span), out var key) && key >= permit.Iat)
            || (Files.TryGetValue(sha256, out var file) && file >= permit.Iat);
    }
}

/// <summary>What a client checks a permit by (L-27.2-2).</summary>
/// <param name="Uid">The server's <c>uid</c>, from its handshake.</param>
/// <param name="Key">Its grant key, the 32 bytes of <c>peers.key</c>.</param>
/// <param name="DeviceKey">The 32 bytes of the device's own public key.</param>
/// <param name="Lifetime"><c>offline.lifetime</c>.</param>
/// <param name="Now">The time, in Unix seconds.</param>
public sealed record PermitTerms(string Uid, ReadOnlyMemory<byte> Key, ReadOnlyMemory<byte> DeviceKey, long Lifetime, long Now);

/// <summary>What a client does of its server's answer (SPEC.md § 27.6).</summary>
public enum ServerStep
{
    /// <summary>It goes on with the server.</summary>
    Server,

    /// <summary>The server is away: it uses its permit (L-27.6-1).</summary>
    Permit,

    /// <summary>It erases its permit and its list (L-27.6-2).</summary>
    Erase,
}

/// <summary>What a client does of a holder's answer (L-27.6-5).</summary>
public enum HolderStep
{
    /// <summary>It keeps what it checks.</summary>
    Keep,

    /// <summary>It signs once more, with the holder's time.</summary>
    Sign,

    /// <summary>It goes on with the next one.</summary>
    Next,
}

/// <summary>
/// Permits, for when the server is away (SPEC.md § 27): what a server signs in advance, what a holder (a mirror, a console that
/// shares) checks before it gives a file on one, and what a client decides.
/// </summary>
/// <remarks>
/// A <b>permit</b> is the server's word, for some days, that one device may read the files of a list; it carries the root of a
/// Merkle tree over that list, and the device proves with a few hashes that a file is in it. A <b>card</b> is its word that a
/// certificate is one of its consoles'. What it takes back it says in a signed list, the <b>withdrawn</b>. All three are signed
/// by its grant key (<c>peers.key</c> in its handshake), each with a <c>purpose</c> of its own. A client has
/// <see cref="LanternClient.PermitAsync"/>, a holder <see cref="Server.Holder"/>, a server
/// <see cref="Server.ServerOptions.Offline"/>. Test vectors: <c>vectors/offline.json</c>.
/// </remarks>
public static partial class OfflineRules
{
    /// <summary>The <c>purpose</c> of a permit.</summary>
    public const string PermitPurpose = "lantern-permit-1";

    /// <summary>The <c>purpose</c> of a card.</summary>
    public const string CardPurpose = "lantern-card-1";

    /// <summary>The <c>purpose</c> of the list of what was withdrawn.</summary>
    public const string WithdrawnPurpose = "lantern-withdrawn-1";

    /// <summary>The least <c>offline.lifetime</c> may be, in seconds: an hour.</summary>
    public const int MinLifetime = 3600;

    /// <summary>The most <c>offline.lifetime</c> may be, in seconds: 30 days.</summary>
    public const int MaxLifetime = 30 * 86400;

    /// <summary>A good <c>offline.lifetime</c>: a week.</summary>
    public const int DefaultLifetime = 7 * 86400;

    /// <summary>The files a permit lists at most (SPEC.md § 13).</summary>
    public const int FilesLimit = 100_000;

    /// <summary>The entries of each list of what was withdrawn, at most (SPEC.md § 13).</summary>
    public const int WithdrawnLimit = 50_000;

    /// <summary>The bytes of a permit, a card or a proof at most (SPEC.md § 13).</summary>
    public const int StatementLimit = 1024;

    /// <summary>The seconds from the holder's time within which a request on a permit is signed (L-27.4-3).</summary>
    public const int Skew = 300;

    /// <summary>The header that carries the permit.</summary>
    public const string PermitHeader = "Lantern-Permit";

    /// <summary>The header that carries the file's place in the list and the hashes that lead to the root.</summary>
    public const string ProofHeader = "Lantern-Proof";

    /// <summary>The header that names the holder's certificate.</summary>
    public const string HolderHeader = "Lantern-Holder";

    /// <summary>What <see cref="HolderHeader"/> says over plain HTTP, on loopback.</summary>
    public const string NoCertificate = "none";

    /// <summary>A holder asks its server for what was withdrawn within this time (L-27.4-5).</summary>
    public static readonly TimeSpan AskEvery = TimeSpan.FromSeconds(60);

    /// <summary>How long it waits for the answer.</summary>
    public static readonly TimeSpan AskTimeout = TimeSpan.FromSeconds(10);

    private static readonly string[] PermitKeys = ["account", "count", "exp", "iat", "key", "purpose", "root", "uid"];
    private static readonly string[] CardKeys = ["exp", "iat", "peer", "purpose", "spki", "uid"];

    [GeneratedRegex(@"^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{86})\z", RegexOptions.CultureInvariant)]
    private static partial Regex StatementPattern();

    [GeneratedRegex(@"^(0|[1-9][0-9]{0,5});path=:([A-Za-z0-9+/]*={0,2}):\z", RegexOptions.CultureInvariant)]
    private static partial Regex ProofPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{8,64}\z", RegexOptions.CultureInvariant)]
    private static partial Regex AccountPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{43}\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();

    internal static bool IsAccount(string text) => AccountPattern().IsMatch(text);

    // A time in Unix seconds, or a count; null for anything else.
    internal static long? Count(JsonElement value) =>
        value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var n) && n is >= 0 and <= Limits.MaxIJsonInteger ? n : null;

    internal static JsonElement? Member(JsonElement document, string name) =>
        document.ValueKind == JsonValueKind.Object && document.TryGetProperty(name, out var found) ? found : null;

    internal static string? Word(JsonElement document, string name) =>
        Member(document, name) is { ValueKind: JsonValueKind.String } found ? found.GetString() : null;

    // The list of a permit, and the tree over it (SPEC.md § 27.2, RFC 9162 § 2.1).

    // What a leaf hashes: the 32 bytes of a SHA-256, after a 0.
    private static byte[] Leaf(string sha256)
    {
        Span<byte> raw = stackalloc byte[33];
        raw[0] = 0;
        Convert.FromHexString(sha256, raw[1..], out _, out _);
        return SHA256.HashData(raw);
    }

    private static byte[] Node(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        Span<byte> raw = stackalloc byte[65];
        raw[0] = 1;
        left.CopyTo(raw[1..]);
        right.CopyTo(raw[33..]);
        return SHA256.HashData(raw);
    }

    // The level above: a last hash without a neighbour goes up as it is, which makes RFC 9162's tree.
    private static byte[][] Above(byte[][] row)
    {
        var above = new byte[(row.Length + 1) / 2][];
        for (var i = 0; i < above.Length; i++)
        {
            above[i] = (2 * i) + 1 < row.Length ? Node(row[2 * i], row[(2 * i) + 1]) : row[2 * i];
        }

        return above;
    }

    /// <summary>The root of the tree over a permit's list: the SHA-256 of its files, each once, in ascending order.</summary>
    public static string FilesRoot(IReadOnlyList<string> files)
    {
        ArgumentNullException.ThrowIfNull(files);
        byte[][] row = [.. files.Select(Leaf)];
        while (row.Length > 1)
        {
            row = Above(row);
        }

        return Convert.ToHexStringLower(row.Length == 0 ? SHA256.HashData([]) : row[0]);
    }

    /// <summary>Where <paramref name="sha256"/> is in <paramref name="files"/>, in ascending order; below 0 when it is not there.</summary>
    internal static int PlaceOf(IReadOnlyList<string> files, string sha256)
    {
        var (low, high) = (0, files.Count - 1);
        while (low <= high)
        {
            var middle = (low + high) / 2;
            var order = string.CompareOrdinal(files[middle], sha256);
            if (order == 0)
            {
                return middle;
            }

            (low, high) = order < 0 ? (middle + 1, high) : (low, middle - 1);
        }

        return -1;
    }

    /// <summary><c>Lantern-Proof</c> for a file of the list (§ 27.4): its place, and the hashes that lead from it to the root.</summary>
    /// <exception cref="DocumentException">The list does not have this file.</exception>
    public static string FileProof(IReadOnlyList<string> files, string sha256)
    {
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(sha256);
        var place = PlaceOf(files, sha256);
        if (place < 0)
        {
            throw new DocumentException("sha256", "the permit does not list this file");
        }

        var path = new List<byte>();
        byte[][] row = [.. files.Select(Leaf)];
        for (var at = place; row.Length > 1; at >>= 1)
        {
            if ((at ^ 1) < row.Length)
            {
                path.AddRange(row[at ^ 1]);
            }

            row = Above(row);
        }

        return Text.Format($"{place};path=:{Convert.ToBase64String([.. path])}:");
    }

    /// <summary>The place and the hashes of a <c>Lantern-Proof</c>; <c>null</c> when it is not one.</summary>
    public static (long Place, IReadOnlyList<ReadOnlyMemory<byte>> Path)? ReadProof(string? text)
    {
        if (text is null || text.Length > StatementLimit || ProofPattern().Match(text.Trim()) is not { Success: true } m
            || PeerRules.FromBase64(m.Groups[2].Value) is not { } raw || raw.Length % 32 != 0)
        {
            return null;
        }

        var path = Enumerable.Range(0, raw.Length / 32).Select(i => new ReadOnlyMemory<byte>(raw, 32 * i, 32));
        return (long.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture), [.. path]);
    }

    /// <summary>Whether <paramref name="path"/> leads from this file, at <paramref name="place"/> of <paramref name="count"/>, to <paramref name="root"/> (RFC 9162 § 2.1.3.2).</summary>
    public static bool ProofLeads(string sha256, long place, long count, IReadOnlyList<ReadOnlyMemory<byte>> path, string root)
    {
        ArgumentNullException.ThrowIfNull(sha256);
        ArgumentNullException.ThrowIfNull(path);
        if (!Vocabulary.IsLowerSha256(sha256) || place < 0 || place >= count)
        {
            return false;
        }

        var (f, s) = (place, count - 1);
        var r = Leaf(sha256);
        foreach (var p in path)
        {
            if (s == 0)
            {
                return false;
            }

            if (f % 2 == 1 || f == s)
            {
                r = Node(p.Span, r);
                while (f != 0 && f % 2 == 0)
                {
                    (f, s) = (f / 2, s / 2);
                }
            }
            else
            {
                r = Node(r, p.Span);
            }

            (f, s) = (f / 2, s / 2);
        }

        return s == 0 && Convert.ToHexStringLower(r) == root;
    }

    // Statements (SPEC.md § 27.1, § 27.5): <payload>.<signature>, as a grant is written.

    private static string Sign(SigningKey key, JsonObject document)
    {
        var payload = Canonical.Serialize(document);
        return Signatures.ToBase64Url(payload) + "." + Signatures.ToBase64Url(key.Sign(payload));
    }

    /// <summary>A permit signed by the server's grant key.</summary>
    /// <exception cref="DocumentException">An account, a key, a root or a number that is not one.</exception>
    public static string SignPermit(SigningKey key, PermitPayload permit)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(permit);
        if (!IsAccount(permit.Account) || !Vocabulary.IsLowerSha256(permit.Root) || permit.Key.Length != 32 || permit.Count < 0 || permit.Iat < 0 || permit.Exp < 0)
        {
            throw new DocumentException("permit", "a permit names an account by 8 to 64 characters of base64url, a key of 32 bytes and a root");
        }

        return Sign(key, new JsonObject
        {
            ["account"] = permit.Account,
            ["count"] = permit.Count,
            ["exp"] = permit.Exp,
            ["iat"] = permit.Iat,
            ["key"] = Convert.ToBase64String(permit.Key.Span),
            ["purpose"] = PermitPurpose,
            ["root"] = permit.Root,
            ["uid"] = permit.Uid,
        });
    }

    /// <summary>A card signed by the server's grant key.</summary>
    /// <exception cref="DocumentException">A peer or a fingerprint that is not one.</exception>
    public static string SignCard(SigningKey key, CardPayload card)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(card);
        if (!Uid.IsUuid(card.Peer) || !Vocabulary.IsLowerSha256(card.Spki) || card.Iat < 0 || card.Exp < 0)
        {
            throw new DocumentException("card", "a card names a peer by its uid, and its certificate by a SHA-256 in lower-case hex");
        }

        return Sign(key, new JsonObject
        {
            ["exp"] = card.Exp,
            ["iat"] = card.Iat,
            ["peer"] = card.Peer,
            ["purpose"] = CardPurpose,
            ["spki"] = card.Spki,
            ["uid"] = card.Uid,
        });
    }

    // The payload of a statement of this purpose that the server `uid` signed, by its very bytes; null otherwise.
    private static JsonElement? ReadStatement(string? text, string purpose, string[] names, string uid, ReadOnlySpan<byte> key)
    {
        if (text is null || text.Length > StatementLimit || StatementPattern().Match(text) is not { Success: true } m
            || PeerRules.FromBase64Url(m.Groups[1].Value) is not { } payload || PeerRules.FromBase64Url(m.Groups[2].Value) is not { } signature)
        {
            return null;
        }

        JsonElement document;
        try
        {
            document = LanternJson.Load(payload, new LoadOptions { Limit = StatementLimit, Where = "statement" });
            if (document.ValueKind != JsonValueKind.Object || !document.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).SequenceEqual(names)
                || !Canonical.Serialize(document).AsSpan().SequenceEqual(payload))
            {
                return null;
            }
        }
        catch (Exception error) when (error is LanternException or ArgumentException)
        {
            return null;
        }

        return Word(document, "purpose") == purpose && Word(document, "uid") == uid
            && Count(document.GetProperty("exp")) is not null && Count(document.GetProperty("iat")) is not null
            && Signatures.Ed25519Verify(key, payload, signature)
            ? document
            : null;
    }

    /// <summary>
    /// What a permit states, when the server <paramref name="uid"/> signed it with its grant key <paramref name="key"/> (32
    /// bytes); <c>null</c> otherwise. Its end is the caller's to check, by its own time.
    /// </summary>
    public static PermitPayload? ReadPermit(string? text, string uid, ReadOnlySpan<byte> key)
    {
        if (ReadStatement(text, PermitPurpose, PermitKeys, uid, key) is not { } said
            || Word(said, "account") is not { } account || !IsAccount(account)
            || Word(said, "root") is not { } root || !Vocabulary.IsLowerSha256(root)
            || Count(said.GetProperty("count")) is not { } count
            || PeerRules.FromBase64(Word(said, "key") ?? string.Empty) is not { Length: 32 } bound)
        {
            return null;
        }

        return new PermitPayload(account, count, said.GetProperty("exp").GetInt64(), said.GetProperty("iat").GetInt64(), bound, root, uid);
    }

    /// <summary>What a card states, when the server <paramref name="uid"/> signed it with its grant key <paramref name="key"/>; <c>null</c> otherwise.</summary>
    public static CardPayload? ReadCard(string? text, string uid, ReadOnlySpan<byte> key) =>
        ReadStatement(text, CardPurpose, CardKeys, uid, key) is { } said
        && Word(said, "peer") is { } peer && Word(said, "spki") is { } spki && Vocabulary.IsLowerSha256(spki)
            ? new CardPayload(said.GetProperty("exp").GetInt64(), said.GetProperty("iat").GetInt64(), peer, spki, uid)
            : null;

    // What was withdrawn (SPEC.md § 27.3).

    private static JsonArray Entries(IReadOnlyDictionary<string, long> entries) =>
        new([.. entries.OrderBy(e => e.Key, StringComparer.Ordinal).Select(e => new JsonArray(e.Key, e.Value))]);

    /// <summary>The document of <c>GET &lt;base&gt;/v1/offline/withdrawn</c>, signed by the server's grant key.</summary>
    public static JsonObject SignWithdrawn(SigningKey key, string uid, Withdrawn withdrawn)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(withdrawn);
        var document = new JsonObject
        {
            ["schema"] = Documents.Schema,
            ["purpose"] = WithdrawnPurpose,
            ["uid"] = uid,
            ["iat"] = withdrawn.Iat,
            ["keys"] = Entries(withdrawn.Keys),
            ["files"] = Entries(withdrawn.Files),
        };
        document["signature"] = Convert.ToBase64String(key.Sign(Canonical.Serialize(document)));
        return document;
    }

    // The names and times of a list of pairs, each of the form `ok`, each once, in ascending order; null otherwise.
    private static Dictionary<string, long>? ReadEntries(JsonElement? value, Func<string, bool> ok)
    {
        if (value is not { ValueKind: JsonValueKind.Array } list || list.GetArrayLength() > WithdrawnLimit)
        {
            return null;
        }

        var entries = new Dictionary<string, long>(list.GetArrayLength(), StringComparer.Ordinal);
        var last = string.Empty;
        foreach (var entry in list.EnumerateArray())
        {
            if (entry.ValueKind != JsonValueKind.Array || entry.GetArrayLength() != 2
                || entry[0] is not { ValueKind: JsonValueKind.String } said || said.GetString() is not { } name || !ok(name)
                || Count(entry[1]) is not { } at || string.CompareOrdinal(name, last) <= 0)
            {
                return null;
            }

            entries[name] = at;
            last = name;
        }

        return entries;
    }

    /// <summary>
    /// What the server <paramref name="uid"/> withdrew, when it signed <paramref name="document"/> with its grant key
    /// <paramref name="key"/>; <c>null</c> otherwise (L-27.4-6). A <c>schema</c> newer than this library's is read as none.
    /// </summary>
    public static Withdrawn? ReadWithdrawn(JsonElement? document, string uid, ReadOnlySpan<byte> key)
    {
        if (document is not { ValueKind: JsonValueKind.Object } said || Member(said, "schema") is not { } schema || Count(schema) != Documents.Schema
            || Word(said, "purpose") != WithdrawnPurpose || Word(said, "uid") != uid
            || Member(said, "iat") is not { } at || Count(at) is not { } iat
            || PeerRules.FromBase64(Word(said, "signature") ?? string.Empty) is not { Length: 64 } signature)
        {
            return null;
        }

        byte[] body;
        try
        {
            var rest = JsonObject.Create(said)!;
            rest.Remove("signature");
            body = Canonical.Serialize(rest);
        }
        catch (ArgumentException)
        {
            return null;
        }

        return Signatures.Ed25519Verify(key, body, signature)
            && ReadEntries(Member(said, "keys"), KeyIdPattern().IsMatch) is { } keys
            && ReadEntries(Member(said, "files"), Vocabulary.IsLowerSha256) is { } files
            ? new Withdrawn(iat, keys, files)
            : null;
    }

    // What a client decides (SPEC.md § 27.6).

    /// <summary>What is wrong with the permit <paramref name="text"/> and its list <paramref name="files"/> (L-27.2-2); <c>null</c> when a client keeps them.</summary>
    public static string? PermitProblem(string? text, IReadOnlyList<string> files, PermitTerms terms)
    {
        ArgumentNullException.ThrowIfNull(files);
        ArgumentNullException.ThrowIfNull(terms);
        if (ReadPermit(text, terms.Uid, terms.Key.Span) is not { } permit)
        {
            return "the permit is not one that this server signed";
        }

        if (!permit.Key.Span.SequenceEqual(terms.DeviceKey.Span))
        {
            return "the permit is bound to another key";
        }

        if (terms.Now >= permit.Exp || permit.Exp > permit.Iat + terms.Lifetime)
        {
            return "the permit is past its end, or longer than offline.lifetime";
        }

        if (!IsList(files))
        {
            return "the list is not of SHA-256, each once, in order";
        }

        return files.Count != permit.Count || FilesRoot(files) != permit.Root ? "the list is not the permit's" : null;
    }

    internal static bool IsList(IReadOnlyList<string> files)
    {
        if (files.Count > FilesLimit)
        {
            return false;
        }

        for (var i = 0; i < files.Count; i++)
        {
            if (!Vocabulary.IsLowerSha256(files[i]) || (i > 0 && string.CompareOrdinal(files[i - 1], files[i]) >= 0))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Whether a client sends its permit to the peer <paramref name="peer"/> (L-27.5-7): <paramref name="card"/> is what that peer
    /// gave for the server <paramref name="uid"/>, whose grant key is <paramref name="key"/>; <paramref name="presented"/>, the
    /// fingerprint of the certificate of the connection the client then uses, <c>null</c> over plain HTTP.
    /// </summary>
    public static bool VouchedFor(string? card, string uid, ReadOnlySpan<byte> key, string? peer, string? presented, long now) =>
        !string.IsNullOrEmpty(peer) && !string.IsNullOrEmpty(presented)
        && ReadCard(card, uid, key) is { } said && said.Exp >= now && said.Peer == peer && said.Spki == presented;

    /// <summary>What a client does of its server's answer, <paramref name="status"/> <c>null</c> when none came for 10 seconds.</summary>
    public static ServerStep WithoutServer(int? status, string? code = null) => (status, code) switch
    {
        (401, _) or (403, "account_frozen") => ServerStep.Erase,
        (null, _) => ServerStep.Permit,
        ( >= 500, not "queued") => ServerStep.Permit,
        _ => ServerStep.Server,
    };

    /// <summary>Whether what a server answered has its permit and its list erased (L-27.6-2).</summary>
    public static bool Erases(Exception error) =>
        error is ProblemException problem && WithoutServer(problem.Status, problem.Code) == ServerStep.Erase;

    /// <summary>
    /// What a client does of a holder's answer. <paramref name="signedAt"/>: the <c>created</c> it signed with;
    /// <paramref name="date"/>: the answer's <c>Date</c>; <paramref name="again"/>: it signed twice already.
    /// </summary>
    public static HolderStep AfterHolder(int? status, long signedAt, long? date, bool again = false) => status switch
    {
        200 or 206 => HolderStep.Keep,
        403 when !again && date is { } at && Math.Abs(at - signedAt) > Skew => HolderStep.Sign,
        _ => HolderStep.Next,
    };

    /// <summary>
    /// The mirrors of a permit's answer that a client may ask (§ 27.1): HTTPS alone, 8 at most, one with a wrong <c>spki</c>
    /// skipped, never read as one without.
    /// </summary>
    public static IReadOnlyList<OfflineMirror> ReadMirrors(JsonElement? value)
    {
        var mirrors = new List<OfflineMirror>();
        if (value is not { ValueKind: JsonValueKind.Array } list)
        {
            return mirrors;
        }

        foreach (var one in list.EnumerateArray().Take(PeerRules.MirrorsLimit))
        {
            var spki = Word(one, "spki");
            if (Word(one, "url") is { } url && (spki is not null || Member(one, "spki") is null) && Usable(new OfflineMirror { Url = url, Spki = spki }) is { } mirror)
            {
                mirrors.Add(mirror);
            }
        }

        return mirrors;
    }

    /// <summary>A mirror as a client asks it, its address without a last slash; <c>null</c> for one that it may not.</summary>
    internal static OfflineMirror? Usable(OfflineMirror mirror) =>
        mirror.Url.StartsWith("https://", StringComparison.Ordinal) && PeerRules.MirrorAllowed(mirror.Url)
        && !mirror.Url.Contains('?', StringComparison.Ordinal) && (mirror.Spki is null || Vocabulary.IsLowerSha256(mirror.Spki))
            ? new OfflineMirror { Url = mirror.Url.TrimEnd('/'), Spki = mirror.Spki }
            : null;
}
