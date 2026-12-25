// SPDX-License-Identifier: MIT

using System.Net;

namespace Lantern.Server;

/// <summary>
/// The networks (<c>10.0.0.0/8</c>, <c>192.0.2.7</c>, <c>::1</c>) of the reverse proxies in front of a server. The limits of
/// pairing, of event streams and of remembered signatures count by address: behind a proxy the connection's address is the
/// proxy's, so every client would share one allowance. <c>X-Forwarded-For</c> is believed only from the proxies the operator
/// names, and only as far as they vouch for it (the rightmost address no trusted proxy owns): a client's own header never
/// chooses its address.
/// </summary>
public sealed class TrustedProxies
{
    private readonly List<(byte[] Base, int Bits)> _networks;

    /// <summary>The proxies of <paramref name="networks"/>, none by default.</summary>
    /// <exception cref="DocumentException">One that is not an address or a network.</exception>
    public TrustedProxies(IEnumerable<string>? networks = null) => _networks = [.. (networks ?? []).Select(Network)];

    /// <summary>
    /// Who asks, for a connection from <paramref name="remote"/>, and whether that address is known to be a proxy's, which many
    /// clients share (<see cref="ServerRequest.RemoteShared"/>): <paramref name="remote"/> itself, unless it is a trusted proxy;
    /// then the rightmost address of <c>X-Forwarded-For</c> that is not a trusted proxy's, or the proxy's, shared, when there is
    /// none or one is unreadable.
    /// <para>
    /// With no proxy named, a local address that forwards for another is one all the same: its header is not believed, but it is
    /// known to be shared. A client from outside cannot pass for one, its address not being local. A connection without an
    /// address (a Unix socket) is shared too.
    /// </para>
    /// </summary>
    public (string? Address, bool Shared) Caller(string? remote, Headers headers)
    {
        ArgumentNullException.ThrowIfNull(headers);
        if (remote is null || Bytes(remote) is not { } peer)
        {
            return (remote, true);
        }

        var address = new IPAddress(peer).ToString();
        if (_networks.Count == 0)
        {
            return (address, (headers.Contains("X-Forwarded-For") || headers.Contains("Forwarded")) && DnsSd.IsLocalAddress(address));
        }

        if (!Trusts(peer))
        {
            return (address, false);
        }

        var hops = headers.Entries.Where(h => h.Name.Equals("X-Forwarded-For", StringComparison.OrdinalIgnoreCase)).SelectMany(h => h.Value.Split(','));
        foreach (var hop in hops.Reverse())
        {
            if (Bytes(hop) is not { } client)
            {
                break; // not an address: nothing past it can be believed
            }

            if (!Trusts(client))
            {
                return (new IPAddress(client).ToString(), false);
            }
        }

        return (address, true);
    }

    private static (byte[] Base, int Bits) Network(string network)
    {
        ArgumentNullException.ThrowIfNull(network);
        var parts = network.Split('/');
        var raw = parts[0].AsSpan().IndexOfAny('%', '[', ']') >= 0 ? null : PeerRules.IpBytes(parts[0]);
        var most = (raw?.Length ?? 0) * 8;
        var bits = parts.Length switch
        {
            1 => most,
            2 when parts[1].Length is > 0 and <= 3 && parts[1].All(char.IsAsciiDigit) => int.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture),
            _ => -1,
        };
        if (raw is null || bits < 0 || bits > most)
        {
            throw new DocumentException("trusted_proxies", Lantern.Text.Format($"\"{Lantern.Text.Clip(network, 80)}\" is not an address or a network, such as 10.0.0.0/8"));
        }

        // The addresses compared are IPv4 ones
        var plain = Plain(raw);
        return plain.Length < raw.Length && bits >= 96 ? (plain, bits - 96) : (raw, bits);
    }

    private bool Trusts(byte[] address) => _networks.Exists(network =>
    {
        if (network.Base.Length != address.Length)
        {
            return false;
        }

        for (var i = 0; i * 8 < network.Bits; i++)
        {
            var left = network.Bits - (i * 8);
            var mask = left >= 8 ? 0xff : (0xff << (8 - left)) & 0xff;
            if (((network.Base[i] ^ address[i]) & mask) != 0)
            {
                return false;
            }
        }

        return true;
    });

    /// <summary>An IPv4-mapped IPv6 address as the IPv4 one, any other as it is.</summary>
    private static byte[] Plain(byte[] raw) =>
        raw.Length == 16 && new IPAddress(raw).IsIPv4MappedToIPv6 ? raw[12..] : raw;

    /// <summary>The bytes of the address in <paramref name="text"/>, which may have a port, brackets or a zone; <c>null</c> for anything else.</summary>
    private static byte[]? Bytes(string text)
    {
        var address = text.Trim();
        var end = address.IndexOf(']', StringComparison.Ordinal);
        if (address.StartsWith('[') && end > 0)
        {
            address = address[1..end];
        }
        else if (address.Count(c => c == ':') == 1)
        {
            address = address[..address.IndexOf(':', StringComparison.Ordinal)];
        }

        return !address.Contains('/', StringComparison.Ordinal) && PeerRules.IpBytes(address) is { } raw ? Plain(raw) : null;
    }
}
