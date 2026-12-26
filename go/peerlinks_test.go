// SPDX-License-Identifier: MIT

package lantern_test

import (
	"strings"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// A link between two devices (SPEC.md § 19.8): its addresses, 169.254.0.0/16, are among a device's
// networks over HTTPS alone, and only while the app says that its user opened one. The
// specification's vectors here; the client's refusals and acceptances in client/peerlinks_internal_test.go.

type peerLinkCase struct {
	Name          string  `json:"name"`
	Address       string  `json:"address"`
	Kind          *string `json:"kind"`
	PlainHTTP     bool    `json:"plain_http"`
	OverPlainHTTP string  `json:"over_plain_http"`
	OverHTTPS     string  `json:"over_https"`
}

func peerLinkCases(t *testing.T) []peerLinkCase {
	t.Helper()
	var v struct {
		Cases []peerLinkCase `json:"cases"`
	}
	testutil.Vectors(t, "peer-links", &v)
	if len(v.Cases) == 0 {
		t.Fatal("no vectors")
	}
	return v.Cases
}

// L-19.8-1, L-19.8-2, L-19.4-6: where an address stands, and what a client does of a peer there.
func TestL19_8TheAddressOfEveryVector(t *testing.T) {
	const sha = "abababababababababababababababababababababababababababababababab"
	for _, c := range peerLinkCases(t) {
		kind := lantern.AddressNone
		if c.Kind != nil {
			kind = lantern.PeerAddressKind(*c.Kind)
		}
		link := kind == lantern.AddressLink
		near := kind == lantern.AddressLoopback || kind == lantern.AddressPrivate || link
		a := c.Address
		if got := lantern.PeerAddress(a); got != kind {
			t.Errorf("%s: %q stands at %q, want %q", c.Name, a, got, kind)
		}
		if got := lantern.PlainHTTPToPeer(a); got != c.PlainHTTP {
			t.Errorf("%s: plain HTTP to %q is %t, want %t", c.Name, a, got, c.PlainHTTP)
		}
		if lantern.IsPrivateAddress(a) != (kind == lantern.AddressPrivate) {
			t.Errorf("%s: %q of a private network is %t", c.Name, a, lantern.IsPrivateAddress(a))
		}
		if lantern.IsLinkAddress(a) != link {
			t.Errorf("%s: %q of a link is %t, want %t", c.Name, a, lantern.IsLinkAddress(a), link)
		}
		if got := lantern.PeerOverLink(a, false); string(got) != c.OverPlainHTTP {
			t.Errorf("%s: over plain HTTP %q, want %q", c.Name, got, c.OverPlainHTTP)
		}
		if got := lantern.PeerOverLink(a, true); string(got) != c.OverHTTPS {
			t.Errorf("%s: over HTTPS %q, want %q", c.Name, got, c.OverHTTPS)
		}
		host, _, _ := strings.Cut(a, "%")
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if got := lantern.MirrorAllowed("http://" + host + ":47116/l/v1/blobs/sha256/" + sha); got != c.PlainHTTP {
			t.Errorf("%s: a file read over plain HTTP at %q is %t, want %t", c.Name, a, got, c.PlainHTTP)
		}
		if _, err := lantern.PeerURL(a, 47116, "/l", false); (err == nil) != c.PlainHTTP {
			t.Errorf("%s: a plain peer's URL at %q: %v, want one %t", c.Name, a, err, c.PlainHTTP)
		}
		// one of a device's networks to a client: a private one, or the link over HTTPS once its user opened it
		if got := lantern.NearPeer(a, true, false); got != c.PlainHTTP {
			t.Errorf("%s: near over HTTPS, no link opened: %t, want %t", c.Name, got, c.PlainHTTP)
		}
		if got := lantern.NearPeer(a, true, true); got != near {
			t.Errorf("%s: near over HTTPS, a link opened: %t, want %t", c.Name, got, near)
		}
		if got := lantern.NearPeer(a, false, true); got != c.PlainHTTP {
			t.Errorf("%s: near over plain HTTP, a link opened: %t, want %t", c.Name, got, c.PlainHTTP)
		}
	}
}

func TestTheVectorsNameEveryKind(t *testing.T) {
	seen := map[lantern.PeerAddressKind]bool{}
	for _, c := range peerLinkCases(t) {
		if c.Kind == nil {
			seen[lantern.AddressNone] = true
		} else {
			seen[lantern.PeerAddressKind(*c.Kind)] = true
		}
	}
	for _, k := range []lantern.PeerAddressKind{lantern.AddressLoopback, lantern.AddressPrivate, lantern.AddressLink, lantern.AddressElsewhere, lantern.AddressNone} {
		if !seen[k] {
			t.Errorf("no vector of kind %q", k)
		}
	}
	if len(seen) != 5 {
		t.Errorf("kinds %v", seen)
	}
}
