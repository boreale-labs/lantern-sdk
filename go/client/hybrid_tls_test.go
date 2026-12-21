// SPDX-License-Identifier: MIT

package client_test

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/client"
)

// SPEC.md § 2, L-2-12: nothing in the client narrows the key exchange groups, so a server that takes
// only the hybrid post-quantum one (X25519 with ML-KEM-768) is reached. Go offers it by default
// (crypto/tls, go 1.24 and later; GODEBUG=tlsmlkem=0 removes it, which a go.mod before 1.24 would too).
func TestAServerThatTakesOnlyTheHybridPostQuantumExchangeIsReached(t *testing.T) {
	s := newShelf(t)
	srv := httptest.NewUnstartedServer(s)
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.url = srv.URL
	c, err := client.New(srv.URL, client.Options{TrustOnFirstUse: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Handshake(t.Context()); err != nil {
		t.Fatalf("a server of the hybrid exchange alone is not reached: %v", err)
	}
}
