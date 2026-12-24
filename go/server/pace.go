// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a server says of the files it sends slower than it could (SPEC.md § 6.7): what Options.Pace calls.

// PaceQuery is who is about to get which file.
type PaceQuery struct {
	SHA256 string
	Size   int64
	// Address is the caller's network address, as the server sees it, behind the proxies Options.TrustedProxies names,
	// or as Options.ClientAddr says.
	Address string
	// Account and DeviceID are the caller's, empty for an anonymous one.
	Account, DeviceID string
}

// Pacer says what slows the file a caller is about to get, nil for nothing: what is true at this time, and nothing in
// place of a guess (L-6.7-2). Whose limit it is is told only to a caller with a token (L-6.7-3).
//
//	func(ctx context.Context, q server.PaceQuery) (*lantern.Pace, error) {
//		if limits.Slows(q.Account) {
//			return &lantern.Pace{Word: lantern.PaceLimited, On: lantern.PaceOnAccount, EndsIn: limits.SecondsLeft(q.Account)}, nil
//		}
//		return nil, nil
//	}
//
// It says, and slows nothing: holding the bytes back is the application's, around the answer's body. One that would
// rather have the client come back later returns a *Problem, NewProblem(429, "slow_down", …) with a Retry-After in its
// Header: a client waits, and does not count it as a failure (Annex B.2). Slowing the bytes and keeping some coming is
// better (L-6.7-5). Any other error is logged, and the file goes without a pace.
type Pacer func(ctx context.Context, q PaceQuery) (*lantern.Pace, error)

// sayPace writes the Lantern-Pace of a file's answer, when there is one to say; a *Problem is the answer instead.
func (s *Server) sayPace(w http.ResponseWriter, r *http.Request, file File) *Problem {
	if s.pace == nil {
		return nil
	}
	c := callerOf(r)
	address, _ := s.callerAddr(r)
	pace, err := s.askPace(r.Context(), PaceQuery{SHA256: file.SHA256, Size: file.Size, Address: address, Account: c.name, DeviceID: c.deviceID})
	if err == nil && pace == nil {
		return nil
	}
	var value string
	if err == nil {
		if c.name == "" {
			*pace = pace.ToldToAnyone()
		}
		value, err = pace.Header()
	}
	if err != nil {
		var p *Problem
		if errors.As(err, &p) {
			return p
		}
		slog.Error("lantern: the pace of a file could not be told", "error", err)
		return nil
	}
	w.Header().Set(lantern.PaceHeader, value)
	return nil
}

// askPace calls the application's function, whose panic costs no file either. The pace it gives is a copy.
func (s *Server) askPace(ctx context.Context, q PaceQuery) (pace *lantern.Pace, err error) {
	defer func() {
		if p := recover(); p != nil {
			pace, err = nil, fmt.Errorf("panic: %v", p)
		}
	}()
	said, err := s.pace(ctx, q)
	if err != nil || said == nil {
		return nil, err
	}
	given := *said
	return &given, nil
}
