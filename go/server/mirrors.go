// SPDX-License-Identifier: MIT

package server

import (
	"cmp"
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The mirrors a server names in a grant's answer (SPEC.md § 19.7): what Options.Sources gives, and what the server
// checks of it before a client sees it. The server goes on serving every file itself (L-19.7-3): `sources` is a hint.

// SourceQuery is who asks for a grant, and for which file.
type SourceQuery struct {
	SHA256 string
	Size   int64
	// Platform is the one the caller named, empty when it named none.
	Platform string
	// Address is the caller's network address, as the server sees it, behind the proxies Options.TrustedProxies names,
	// or as Options.ClientAddr says.
	Address string
	// Account and DeviceID are the caller's, empty for an anonymous one.
	Account, DeviceID string
}

// SourceNamer names the mirrors that hold a file, in the order to try them. Name only one that was checked to hold these
// bytes (L-19.7-2), and Spread them so that a thousand devices that ask at once do not all go to the first:
//
//	func(ctx context.Context, q server.SourceQuery) ([]lantern.GrantSource, error) {
//		return server.Spread(mirrorsThatHold(q.SHA256), q), nil
//	}
type SourceNamer func(ctx context.Context, q SourceQuery) ([]lantern.GrantSource, error)

// Spread is mirrors that would do as well for this caller, the least busy first and those as busy in an order that
// differs from one caller, and one file, to the next (L-19.7-19); a device that asks again goes back to its own.
func Spread(sources []lantern.GrantSource, q SourceQuery) []lantern.GrantSource {
	type ranked struct {
		source lantern.GrantSource
		busy   int
		mixed  [sha256.Size]byte
	}
	all := make([]ranked, len(sources))
	for i, s := range sources {
		all[i] = ranked{s, 1, sha256.Sum256([]byte(q.Address + "\n" + q.SHA256 + "\n" + s.URL))}
		if s.Load != nil {
			switch *s.Load {
			case lantern.LoadLow:
				all[i].busy = 0
			case lantern.LoadHigh:
				all[i].busy = 2
			}
		}
	}
	slices.SortStableFunc(all, func(a, b ranked) int {
		return cmp.Or(cmp.Compare(a.busy, b.busy), slices.Compare(a.mixed[:], b.mixed[:]))
	})
	out := make([]lantern.GrantSource, len(all))
	for i, r := range all {
		out[i] = r.source
	}
	return out
}

// sourcesFor is the `sources` of a grant's answer: those Options.Sources gives that a client may use (L-19.7-1), one at
// a private address for a caller of a private network alone (L-19.7-4), 8 at most. A mirror is a hint: when naming them
// fails, that is logged, and the grant goes without any.
func (s *Server) sourcesFor(r *http.Request, c *caller, platform, sha string, size int64) lantern.GrantSources {
	if s.sources == nil {
		return nil
	}
	address, shared := s.callerAddr(r)
	q := SourceQuery{SHA256: sha, Size: size, Platform: platform, Address: address, Account: c.name, DeviceID: c.deviceID}
	named, err := s.nameSources(r.Context(), q)
	if err != nil {
		slog.Error("lantern: the sources of a grant could not be named", "error", err)
		return nil
	}
	near := !shared && lantern.PlainHTTPToPeer(address) // a proxy's address says nothing of who is behind it
	var out lantern.GrantSources
	for _, source := range named {
		if !lantern.SourceUsable(source) {
			slog.Warn("lantern: a mirror whose address or spki is not one is not named", "url", lantern.Clip(source.URL, 200))
			continue
		}
		if u, err := url.Parse(source.URL); err != nil || !near && lantern.PlainHTTPToPeer(u.Hostname()) {
			continue
		}
		if out = append(out, source); len(out) == lantern.SourcesLimit {
			break
		}
	}
	return out
}

// nameSources calls the application's function, whose panic costs no grant either.
func (s *Server) nameSources(ctx context.Context, q SourceQuery) (named []lantern.GrantSource, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("panic: %v", p)
		}
	}()
	return s.sources(ctx, q)
}
