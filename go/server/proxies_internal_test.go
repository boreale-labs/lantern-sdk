// SPDX-License-Identifier: MIT

package server

import (
	"net/http"
	"testing"
)

func TestCallerBehindProxies(t *testing.T) {
	named := []string{"10.0.0.0/8", "2001:db8:ff::/48", "192.0.2.7"}
	type want struct {
		address string
		shared  bool
	}
	for _, c := range []struct {
		name     string
		networks []string
		remote   string
		headers  http.Header
		want     want
	}{
		{"named", named, "10.1.2.3:5000", via("198.51.100.4"), want{"198.51.100.4", false}},
		{"named, IPv4-mapped", named, "[::ffff:10.1.2.3]:5000", via("198.51.100.4"), want{"198.51.100.4", false}},
		{"named, IPv6", named, "[2001:db8:ff::1]:5000", via("2001:db8:0:1::5"), want{"2001:db8:0:1::5", false}},
		{"what the client wrote itself is on the left", named, "10.1.2.3:5000", via("203.0.113.9, 198.51.100.4, 192.0.2.7"), want{"198.51.100.4", false}},
		{"several headers", named, "10.1.2.3:5000", via("203.0.113.9", "198.51.100.4"), want{"198.51.100.4", false}},
		{"a port", named, "10.1.2.3:5000", via("198.51.100.4:4431"), want{"198.51.100.4", false}},
		{"a port, IPv6", named, "10.1.2.3:5000", via("[2001:db8:0:1::5]:443"), want{"2001:db8:0:1::5", false}},
		{"a client at home is one client", named, "10.1.2.3:5000", via("192.168.1.20"), want{"192.168.1.20", false}},
		{"not from a named proxy", named, "198.51.100.9:5000", via("203.0.113.1"), want{"198.51.100.9", false}},
		{"nor a local one", named, "192.168.1.5:5000", via("203.0.113.1"), want{"192.168.1.5", false}},
		{"no header", named, "10.1.2.3:5000", nil, want{"10.1.2.3", true}},
		{"an empty one", named, "10.1.2.3:5000", via(""), want{"10.1.2.3", true}},
		{"no address", named, "10.1.2.3:5000", via("unknown"), want{"10.1.2.3", true}},
		{"nothing past one", named, "10.1.2.3:5000", via("198.51.100.4, unknown"), want{"10.1.2.3", true}},
		{"proxies alone", named, "10.1.2.3:5000", via("10.0.0.9"), want{"10.1.2.3", true}},
		{"host bits", []string{"10.9.9.9/8"}, "10.1.2.3:5000", via("198.51.100.4"), want{"198.51.100.4", false}},
		{"a mapped network", []string{"::ffff:10.0.0.0/104"}, "10.1.2.3:5000", via("198.51.100.4"), want{"198.51.100.4", false}},
		{"none named, a local proxy", nil, "172.17.0.1:5000", via("198.51.100.4"), want{"172.17.0.1", true}},
		{"none named, Forwarded", nil, "[::1]:5000", http.Header{"Forwarded": {"for=198.51.100.4"}}, want{"::1", true}},
		{"none named, a local client", nil, "192.168.1.5:5000", nil, want{"192.168.1.5", false}},
		{"none named, from outside", nil, "198.51.100.9:5000", via("203.0.113.1"), want{"198.51.100.9", false}},
		{"a zone", nil, "[fe80::1%eth0]:5000", nil, want{"fe80::1", false}},
		{"a Unix socket", nil, "@", nil, want{"@", true}},
	} {
		proxies, err := trustedProxiesOf(c.networks)
		if err != nil {
			t.Fatal(err)
		}
		address, shared := (&Server{proxies: proxies}).callerAddr(&http.Request{RemoteAddr: c.remote, Header: c.headers})
		if (want{address, shared}) != c.want {
			t.Errorf("%s: %s %v, want %+v", c.name, address, shared, c.want)
		}
	}
	for _, bad := range []string{"", "proxy", "10.0.0.0/33", "10.0.0.0/", "10.0.0.0/8/8", "10.0.0/8", "::/129", "::1/x", "fe80::1%eth0"} {
		if _, err := trustedProxiesOf([]string{bad}); err == nil {
			t.Errorf("%q is taken for a network", bad)
		}
	}
}

func via(values ...string) http.Header { return http.Header{"X-Forwarded-For": values} }
