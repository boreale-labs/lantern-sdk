// SPDX-License-Identifier: MIT

package server_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// What one network holds of the signatures a server remembers: a fleet behind a proxy is not held to one network's
// share, and no client chooses its own address.
func TestANetworkHoldsAShareOfTheSignatures(t *testing.T) {
	const devices = 12
	token := func(i int) string { return fmt.Sprintf("et_%040d", i) }
	keys := make([]*lantern.SigningKey, devices)
	for i := range keys {
		var err error
		if keys[i], err = lantern.NewSigningKey(bytes.Repeat([]byte{byte(i + 1)}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	proxy := func(int) string { return "172.17.0.1" }
	forwarded := func(i int) string { return fmt.Sprintf("198.51.100.%d", i+1) }
	one := func(int) string { return "198.51.100.1" }
	for _, c := range []struct {
		name    string
		opts    server.Options
		remote  func(int) string
		via     func(int) string
		refused int
	}{
		{"one address", server.Options{}, one, nil, 2},
		{"one IPv6 /64", server.Options{}, func(i int) string { return fmt.Sprintf("[2001:db8:0:1::%x]", i+1) }, nil, 2},
		{"as many /64", server.Options{}, func(i int) string { return fmt.Sprintf("[2001:db8:0:%x::1]", i+1) }, nil, 0},
		{"a larger share", server.Options{NonceNetworkLimit: 40}, one, nil, 0},
		{"a named proxy", server.Options{TrustedProxies: []string{"172.17.0.0/16"}}, proxy, forwarded, 0},
		{"a named proxy that does not say", server.Options{TrustedProxies: []string{"172.17.0.0/16"}}, proxy, nil, 0},
		{"a proxy that is not named", server.Options{}, proxy, forwarded, 0},
		{"one client of a named proxy, which writes the header too", server.Options{TrustedProxies: []string{"172.17.0.1"}}, proxy,
			func(i int) string { return fmt.Sprintf("203.0.113.%d, 198.51.100.1", i+1) }, 2},
		{"a client from outside that writes the header", server.Options{}, one, forwarded, 2},
		{"ClientAddr", server.Options{ClientAddr: func(r *http.Request) string { return r.Header.Get("X-Forwarded-For") }}, proxy, forwarded, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: []string{"library"}})
			for i, key := range keys {
				if _, err := accounts.AddToken(token(i), "lea", "Console", []string{"library"}, server.IssueOptions{Key: key.Public()}); err != nil {
					t.Fatal(err)
				}
			}
			opts := c.opts
			opts.UID, opts.Name, opts.Accounts, opts.NonceLimit = uid, "Fleet", accounts, 40 // 10 for a network, 4 for a device
			s, err := server.New(server.NewMemoryLibrary(demo.Base), opts)
			if err != nil {
				t.Fatal(err)
			}
			refused := 0
			for i, key := range keys {
				r := httptest.NewRequestWithContext(context.Background(), "GET", "http://shelf.example.org"+demo.Base+"/v1/apps", nil)
				r.RemoteAddr = c.remote(i) + ":5000"
				r.Header.Set("Authorization", "Bearer "+token(i))
				if c.via != nil {
					r.Header.Set("X-Forwarded-For", c.via(i))
				}
				if err := lantern.SignRequest(key, "GET", r.URL.String(), r.Header, nil, lantern.SignOptions{}); err != nil {
					t.Fatal(err)
				}
				w := httptest.NewRecorder()
				s.ServeHTTP(w, r)
				switch w.Code {
				case 200:
				case 429:
					refused++
				default:
					t.Fatalf("%d %s", w.Code, w.Body)
				}
			}
			if refused != c.refused {
				t.Errorf("%d refused, want %d", refused, c.refused)
			}
		})
	}
	accounts := server.NewMemoryAccounts()
	for name, opts := range map[string]server.Options{
		"a share below 0":   {Accounts: accounts, NonceNetworkLimit: -1},
		"without accounts":  {NonceNetworkLimit: 5},
		"not a network":     {TrustedProxies: []string{"proxy"}},
		"both ways to name": {TrustedProxies: []string{"::1"}, ClientAddr: func(*http.Request) string { return "" }},
	} {
		opts.UID, opts.Name = uid, "Fleet"
		if _, err := server.New(server.NewMemoryLibrary(demo.Base), opts); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
}
