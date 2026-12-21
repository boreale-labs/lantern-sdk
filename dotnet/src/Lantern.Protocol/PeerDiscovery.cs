// SPDX-License-Identifier: MIT

using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Lantern;

/// <summary>What a peer says of itself (SPEC.md § 19.5), to announce it by a discovery reply or by DNS-SD.</summary>
/// <param name="Uid">The peer's own <c>uid</c>.</param>
/// <param name="Name">Its name.</param>
/// <param name="Port">Its port.</param>
/// <param name="Base">Its base path.</param>
/// <param name="Tls">Whether it speaks HTTPS.</param>
/// <param name="Slots">The downloads it serves at once, 1 to 8.</param>
/// <param name="Servers">The <c>uid</c>s of the servers whose grants it takes, at most 16.</param>
/// <param name="Spki">The fingerprint of the certificate it serves (§ 5.3): required when <paramref name="Tls"/>, absent otherwise (L-19.5-3).</param>
public sealed record PeerAdvert(string Uid, string Name, int Port, string Base, bool Tls, int Slots, IReadOnlyList<string> Servers, string? Spki = null)
{
    /// <summary>The fingerprint of a certificate, to announce: the SHA-256 of its DER <c>SubjectPublicKeyInfo</c> (§ 5.3).</summary>
    public static string FingerprintOf(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return Lantern.Spki.Sha256(certificate.RawData);
    }
}

/// <summary>
/// Finding peers (SPEC.md § 19.5): the datagram that asks for them, a peer's reply and its DNS-SD record, read by a
/// client and written by a peer. A reply is a hint, as a server's is (§ 4.1); what protects a client is the pin
/// (§ 19.6, <see cref="PeerPinning"/>).
/// </summary>
public static class PeerDiscovery
{
    private const int MaxServers = 16;

    /// <summary>The datagram that also asks the peers of the network. A client sends it at most once a minute (L-19.5-2).</summary>
    public static ReadOnlySpan<byte> Request => """{"schema":1,"lantern":"discover","peers":true}"""u8;

    private static bool WellFormed(PeerAdvert advert, out string problem)
    {
        problem = string.Empty;
        if (!IsPeerUid(advert.Uid) || advert.Port is < 1 or > 65535 || !ServerDiscovery.BaseOk(advert.Base)
            || advert.Slots is < 1 or > 8 || advert.Servers.Count > MaxServers || advert.Servers.Any(s => s.Length is < 1 or > 64))
        {
            problem = "a field is not of a peer's form";
            return false;
        }

        // L-19.5-3: a peer that speaks HTTPS gives its fingerprint, a peer that speaks plain HTTP gives none.
        if (advert.Tls != (advert.Spki is not null) || (advert.Spki is not null && !Spki.IsSha256Hex(advert.Spki)))
        {
            problem = advert.Tls ? "a peer that speaks HTTPS gives the fingerprint of its certificate" : "a peer that speaks plain HTTP gives no fingerprint";
            return false;
        }

        return true;
    }

    /// <summary>
    /// A peer's discovery reply, unicast to a client that asked for peers (SPEC.md § 19.5), with <c>spki</c> when it
    /// speaks HTTPS (L-19.5-3).
    /// </summary>
    /// <exception cref="DocumentException">A field is not of a peer's form, the reply is longer than a datagram may be, or <c>spki</c> is missing for HTTPS (or given for plain HTTP).</exception>
    public static byte[] MakeReply(PeerAdvert advert)
    {
        ArgumentNullException.ThrowIfNull(advert);
        if (!WellFormed(advert, out var problem))
        {
            throw new DocumentException("peer", problem);
        }

        var b = new StringBuilder("{\"schema\":1,\"lantern\":\"peer\",\"uid\":");
        b.Append(Quote(advert.Uid)).Append(",\"name\":").Append(Quote(Text.Printable(advert.Name, Limits.MaxName).Replace('\n', ' ')))
            .Append(",\"port\":").Append(advert.Port.ToString(CultureInfo.InvariantCulture))
            .Append(",\"base\":").Append(Quote(advert.Base))
            .Append(",\"tls\":").Append(advert.Tls ? "true" : "false")
            .Append(",\"slots\":").Append(advert.Slots.ToString(CultureInfo.InvariantCulture))
            .Append(",\"servers\":[").Append(string.Join(',', advert.Servers.Select(Quote))).Append(']');
        if (advert.Spki is not null)
        {
            b.Append(",\"spki\":").Append(Quote(advert.Spki.ToLowerInvariant()));
        }

        var bytes = Encoding.UTF8.GetBytes(b.Append('}').ToString());
        return bytes.Length <= Limits.MaxDatagram ? bytes : throw new DocumentException("peer", "a reply longer than a datagram may be");
    }

    /// <summary>
    /// A peer's DNS-SD TXT record (SPEC.md § 19.5): <c>uid=</c> (L-19.5-4), <c>servers=</c>, <c>path=</c>, <c>v=1</c>,
    /// <c>tls=</c> and, when it speaks HTTPS, <c>spki=</c> (L-19.5-3).
    /// </summary>
    /// <exception cref="DocumentException">As <see cref="MakeReply"/>.</exception>
    public static IReadOnlyList<KeyValuePair<string, string>> MakeTxt(PeerAdvert advert)
    {
        ArgumentNullException.ThrowIfNull(advert);
        if (!WellFormed(advert, out var problem))
        {
            throw new DocumentException("peer", problem);
        }

        List<KeyValuePair<string, string>> txt =
        [
            new("uid", advert.Uid),
            new("servers", string.Join(',', advert.Servers)),
            new("path", advert.Base),
            new("v", "1"),
            new("tls", advert.Tls ? "1" : "0"),
        ];
        if (advert.Spki is not null)
        {
            txt.Add(new("spki", advert.Spki.ToLowerInvariant()));
        }

        return txt;
    }

    private static string Quote(string text) => Encoding.UTF8.GetString(Canonical.Serialize(System.Text.Json.Nodes.JsonValue.Create(text)));

    /// <summary>Whether <paramref name="uid"/> is the form of a peer's <c>uid</c> (SPEC.md § 4.2, § 19.5): a UUID in lower case.</summary>
    public static bool IsPeerUid(string? uid) => uid is not null && Uid.IsUuid(uid) && uid.All(c => !char.IsAsciiLetterUpper(c));

    /// <summary>
    /// The <c>uid</c> of a peer found by DNS-SD (SPEC.md § 19.5, L-19.5-5, L-19.5-6): the TXT key <c>uid</c>, or when the
    /// record has none the <c>uid</c> of a reply from the peer's address (<paramref name="reply"/>, when the client asked
    /// it); <c>null</c> when the peer cannot be identified: a record whose <c>uid</c> is not a lower-case UUID, a record
    /// and a reply that disagree, or no <c>uid</c> at all. The instance name is a label, and is no argument here.
    /// Test vectors: <c>vectors/peer-pinning.json</c>, <c>identity</c>.
    /// </summary>
    public static string? Identify(string? txt, string? reply = null)
    {
        if (txt is null)
        {
            return IsPeerUid(reply) ? reply : null;
        }

        return IsPeerUid(txt) && (reply is null || reply == txt) ? txt : null;
    }

    private static bool LowerSpki(string text) => text.Length == 64 && text.All(c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    /// <summary>
    /// Reads a peer's reply (SPEC.md § 19.5), or <c>null</c> when it is not one this library reads: above 1200 bytes,
    /// not UTF-8 JSON, of a newer schema, not a peer's, with a field not of its form (a <c>spki</c> that is not 64
    /// lower-case hex digits, or one given by a peer that speaks plain HTTP, included), or plain HTTP from an address
    /// outside a private network (a grant never goes there, L-19.4-6). A hint, as any reply. A peer that speaks HTTPS
    /// and gives no <c>spki</c> is read: it is an older peer, <see cref="PeerState.Unpinnable"/>.
    /// </summary>
    public static Peer? ReadReply(ReadOnlySpan<byte> data, string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (data.Length > Limits.MaxDatagram)
        {
            return null;
        }

        JsonElement doc;
        try
        {
            doc = LanternJson.Load(data, new LoadOptions { Limit = Limits.MaxDatagram, Where = "peer reply" });
        }
        catch (LanternException)
        {
            return null;
        }

        if (doc.ValueKind != JsonValueKind.Object
            || !doc.TryGetProperty("schema", out var schemaElement) || !ServerDiscovery.Integer(schemaElement, out var schema)
            || schema < 1 || schema > Documents.Schema)
        {
            return null;
        }

        string? Str(string key) => doc.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var uid = Str("uid");
        var name = Str("name");
        var path = Str("base");
        if (Str("lantern") != "peer" || uid is null || uid.Length is < 1 or > 64 || name is null || path is null || !ServerDiscovery.BaseOk(path)
            || !doc.TryGetProperty("tls", out var tlsElement) || tlsElement.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
            || !doc.TryGetProperty("port", out var portElement) || !ServerDiscovery.Integer(portElement, out var port) || port is < 1 or > 65535
            || !doc.TryGetProperty("slots", out var slotsElement) || !ServerDiscovery.Integer(slotsElement, out var slots) || slots is < 1 or > 8
            || !doc.TryGetProperty("servers", out var list) || list.ValueKind != JsonValueKind.Array || list.GetArrayLength() > MaxServers)
        {
            return null;
        }

        var tls = tlsElement.GetBoolean();
        string? spki = null;
        if (doc.TryGetProperty("spki", out var spkiElement))
        {
            spki = spkiElement.ValueKind == JsonValueKind.String ? spkiElement.GetString() : null;
            if (!tls || spki is null || !LowerSpki(spki))
            {
                return null;
            }
        }

        var servers = new List<string>();
        foreach (var v in list.EnumerateArray())
        {
            if (v.ValueKind != JsonValueKind.String || v.GetString() is not { Length: <= 64 } s)
            {
                return null;
            }

            servers.Add(s);
        }

        // L-19.5-5: a uid that is not a lower-case UUID leaves a peer that cannot be identified (nothing is pinned for it).
        return Found(address, (int)port, path, tls, Identify(null, uid), name, (int)slots, servers, spki);
    }

    /// <summary>
    /// Reads a peer's DNS-SD record (SPEC.md § 19.5: <c>servers=</c>, <c>path=</c>, <c>v=1</c>, <c>tls=0|1</c>,
    /// <c>spki=</c>), or <c>null</c> when it is not one this library reads (a <c>spki</c> that is not 64 lower-case hex
    /// digits, or given with <c>tls=0</c>, included). A peer's slots are not advertised: one is assumed. Its <c>uid</c>
    /// is the key <c>uid</c>'s, or <paramref name="replyUid"/>, the one a reply from the same address gave (L-19.5-5,
    /// L-19.5-6); the instance <paramref name="name"/> is a label for people and never a <c>uid</c>, so a peer that gives
    /// none has none (<see cref="Peer.Uid"/> is <c>null</c>, the pin is kept by nobody, L-19.6-6). <paramref name="txt"/>
    /// maps the record's keys to their values.
    /// </summary>
    public static Peer? FromTxt(string address, int port, IReadOnlyDictionary<string, string> txt, string name, string? replyUid = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        ArgumentNullException.ThrowIfNull(txt);
        ArgumentNullException.ThrowIfNull(name);
        txt.TryGetValue("servers", out var servers);
        txt.TryGetValue("path", out var path);
        txt.TryGetValue("v", out var version);
        txt.TryGetValue("tls", out var tlsText);
        if (path is null || !ServerDiscovery.BaseOk(path) || port is < 1 or > 65535
            || version is null || !int.TryParse(version, NumberStyles.None, CultureInfo.InvariantCulture, out var v) || v < 1
            || tlsText is not ("0" or "1"))
        {
            return null;
        }

        var tls = tlsText == "1";
        txt.TryGetValue("spki", out var spki);
        if (spki is not null && (!tls || !LowerSpki(spki)))
        {
            return null;
        }

        List<string> uids = [.. (servers ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries)];
        return uids.Count > MaxServers || uids.Any(s => s.Length > 64)
            ? null
            : Found(address, port, path, tls, Identify(txt.GetValueOrDefault("uid"), replyUid), name, 1, uids, spki);
    }

    private static Peer? Found(string address, int port, string path, bool tls, string? uid, string name, int slots, List<string> servers, string? spki)
    {
        string url;
        try
        {
            url = PeerRules.PeerUrl(address, port, path, tls);
        }
        catch (LanternException)
        {
            return null;
        }

        return new Peer(address, port, path, tls, uid, Text.Printable(name, Limits.MaxName).Replace('\n', ' '), slots, servers, url, spki);
    }
}
