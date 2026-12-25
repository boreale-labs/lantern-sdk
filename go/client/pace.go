// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"math"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What slows a file while the client reads it (SPEC.md § 6.7, Annex B.2): what its server or its mirror says of itself,
// and the waits they ask for.

// longestWait is how long the client waits for its server in all, without a byte, unless Options.LongestWait says.
const longestWait = 10 * time.Minute

// Heard is what was heard of a file (Options.OnPace).
type Heard struct {
	// SHA256 is the file's, as its document writes it.
	SHA256 string
	// Source is who said it: "source" (a mirror the grant names), "peer", "mirror" or "server", as DownloadVia gives
	// it. What a peer gave is not told in telemetry (L-5.10-59).
	Source string
	// Pace is what it says of itself, nil when it says nothing.
	Pace *lantern.Pace
	// Wait is 0 as the bytes of a request begin; else it asked to come back later, and this is the time left.
	Wait time.Duration
}

// paceOf is what a file's answer says of its pace: a mirror and a peer know no account (L-6.7-6).
func paceOf(h http.Header, from string) *lantern.Pace {
	pace := lantern.ReadPace(strings.Join(h.Values(lantern.PaceHeader), ", "))
	if pace != nil && from != fromServer {
		*pace = pace.ToldToAnyone()
	}
	return pace
}

// hear tells the application that the bytes of an answer begin.
func (c *Client) hear(sha, from string, h http.Header) {
	if c.onPace != nil {
		c.onPace(Heard{SHA256: sha, Source: from, Pace: paceOf(h, from)})
	}
}

// later is the waits a server or a mirror asked for since it last gave a byte (Annex B.2).
type later struct {
	until  time.Time // zero: it may be asked
	waited time.Duration
	times  int
	pace   *lantern.Pace // what it said of itself with the last one
}

// asksForLater is the answer of a server or a mirror that asks to come back later, a 429 or a 503 with Retry-After:
// a wait, and not a failure. nil for any other error.
func asksForLater(err error) *lantern.ProblemError {
	if errors.Is(err, lantern.ErrInMaintenance) {
		return nil // the end of a maintenance is waited for as the application says, however long (SPEC.md § 4.4)
	}
	var said *lantern.ProblemError
	var status *sourceStatusError
	if errors.As(err, &status) {
		said = status.answer
	} else if !errors.As(err, &said) {
		return nil
	}
	timed := said.RetryAfter > 0 || strings.TrimSpace(said.Header("Retry-After")) == "0"
	if said.Status == http.StatusTooManyRequests || said.Status == http.StatusServiceUnavailable && timed {
		return said
	}
	return nil
}

// asked is how long to leave it alone when err asks to come back later: what Retry-After says, or longer, as it
// doubles each time. false when err asks for no wait, and for more than patience in all.
func (l *later) asked(err error, now time.Time, patience time.Duration) (time.Duration, bool) {
	said := asksForLater(err)
	if said == nil {
		return 0, false
	}
	seconds := math.Min(60, math.Pow(2, math.Min(float64(l.times), 6)))
	if l.times > 0 {
		seconds *= 1 + rand.Float64()/4
	}
	seconds = math.Max(seconds, float64(said.RetryAfter))
	if l.waited.Seconds()+seconds > patience.Seconds() { // before it is a Duration, which years do not fit
		return 0, false
	}
	wait := time.Duration(seconds * float64(time.Second))
	l.times++
	l.waited += wait
	l.until, l.pace = now.Add(wait), said.Pace
	return wait, true
}

// left is the time before it may be asked again.
func (l *later) left(now time.Time) time.Duration {
	if l == nil || l.until.IsZero() {
		return 0
	}
	return max(0, l.until.Sub(now))
}

// waitFor waits as from asked, the application told of it every second, until ctx ends.
func (c *Client) waitFor(ctx context.Context, sha, from string, pace *lantern.Pace, wait time.Duration) error {
	if pace != nil && from != fromServer {
		told := pace.ToldToAnyone()
		pace = &told
	}
	for wait > 0 {
		step := wait
		if c.onPace != nil {
			c.onPace(Heard{SHA256: sha, Source: from, Pace: pace, Wait: wait})
			step = min(wait, time.Second)
		}
		if err := c.sleep(ctx, step); err != nil {
			return err
		}
		wait -= step
	}
	return nil
}

// sleep lets d pass, or gives ctx's error when it ends first.
func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}
