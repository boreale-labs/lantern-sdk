// SPDX-License-Identifier: MIT

package server

import (
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The address of a client behind reverse proxies. The limits of pairing, of event streams and of remembered signatures
// count by address: behind a proxy the connection's address is the proxy's, so every client would share one allowance.
// `X-Forwarded-For` is believed only from the proxies Options.TrustedProxies names, and only as far as they vouch for
// it (the rightmost address no trusted proxy owns): a client's own header never chooses its address.

// trustedProxies are the networks of the proxies in front of the server.
type trustedProxies []netip.Prefix

func trustedProxiesOf(networks []string) (trustedProxies, error) {
	var out trustedProxies
	for _, network := range networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			addr, aerr := netip.ParseAddr(network)
			if aerr != nil || addr.Zone() != "" {
				return nil, fmt.Errorf("lantern: TrustedProxies: %q is not an address or a network, such as 10.0.0.0/8", lantern.Clip(network, 80))
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if prefix.Addr().Is4In6() && prefix.Bits() >= 96 { // the addresses compared are IPv4 ones
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func (t trustedProxies) trusts(addr netip.Addr) bool {
	return slices.ContainsFunc(t, func(p netip.Prefix) bool { return p.Contains(addr) })
}

// addressIn is the address in text, which may have a port, brackets or a zone; an IPv4-mapped one is the IPv4 address.
func addressIn(text string) (netip.Addr, bool) {
	text = strings.TrimSpace(text)
	if port, err := netip.ParseAddrPort(text); err == nil {
		return port.Addr().WithZone("").Unmap(), true
	}
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(text, "["), "]"))
	return addr.WithZone("").Unmap(), err == nil
}

// callerAddr is the network address of a request's caller, and whether it is known to be a proxy's, which many clients
// share. It is the one Options.ClientAddr names, else the connection's, unless that is a trusted proxy; then the
// rightmost address of X-Forwarded-For that is not a trusted proxy's, or the proxy's, shared, when there is none or one
// is unreadable. With no proxy named, a local address that forwards for another is one all the same: its header is not
// believed, but it is known to be shared. A client from outside cannot pass for one, its address not being local. A
// connection without an address (a Unix socket) is shared too.
func (s *Server) callerAddr(r *http.Request) (address string, shared bool) {
	if s.addrOf != nil {
		named := s.addrOf(r)
		if ip, err := netip.ParseAddr(named); err == nil {
			named = ip.WithZone("").Unmap().String()
		}
		return named, false
	}
	peer, ok := addressIn(r.RemoteAddr)
	if !ok {
		return r.RemoteAddr, true
	}
	forwarded := r.Header.Values("X-Forwarded-For")
	if len(s.proxies) == 0 {
		return peer.String(), (len(forwarded) > 0 || len(r.Header.Values("Forwarded")) > 0) && isLocal(peer)
	}
	if !s.proxies.trusts(peer) {
		return peer.String(), false
	}
	hops := strings.Split(strings.Join(forwarded, ","), ",")
	for _, hop := range slices.Backward(hops) {
		addr, ok := addressIn(hop)
		if !ok {
			break // a hop that is not an address: nothing past it can be believed
		}
		if !s.proxies.trusts(addr) {
			return addr.String(), false
		}
	}
	return peer.String(), true
}
