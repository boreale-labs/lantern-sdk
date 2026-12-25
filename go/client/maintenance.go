// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// What a client knows of its server's maintenance (SPEC.md § 4.4), and what waits for its end: which families are asked
// nothing (L-4.4-16), and when the handshake is read again (L-4.4-17, L-18.2-4).

// waiting is what the server said of its maintenance. It is safe for concurrent use.
type waiting struct {
	clock func() time.Time // the device's, not the server's

	mu    sync.Mutex
	said  *lantern.Maintenance // planned or under way; nil without one
	reads int                  // how many times it was read: who waited sees that another call read it since
	at    time.Time            // when it was last read
	again time.Time            // when an event has the handshake read again; zero without one
}

// keep is told what the server just said of its maintenance.
func (w *waiting) keep(found *lantern.Maintenance) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.said, w.at, w.again = found, w.clock(), time.Time{}
	w.reads++
}

// announced is told of the event `maintenance`: the handshake is read again, after a wait of its own (L-18.2-4).
func (w *waiting) announced(spread any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if due := w.clock().Add(lantern.MaintenanceWait(spread)); w.again.IsZero() || due.Before(w.again) {
		w.again = due
	}
}

func (w *waiting) last() (said *lantern.Maintenance, reads int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.said, w.reads
}

// due is how long before the handshake is to be read again because of a maintenance, 0 when it is time; false when
// nothing asks for it.
func (w *waiting) due() (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.dueLocked()
}

func (w *waiting) dueLocked() (time.Duration, bool) {
	at := w.again
	if w.said != nil && w.said.Active {
		if asked := w.at.Add(w.said.RetryAfter()); at.IsZero() || asked.Before(at) {
			at = asked
		}
	}
	if at.IsZero() {
		return 0, false
	}
	return max(0, at.Sub(w.clock())), true
}

// holds is whether a call of family waits, and for how long: 0 when the handshake is read first.
func (w *waiting) holds(family string) (time.Duration, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if family == "" {
		return 0, false
	}
	if !w.again.IsZero() && !w.clock().Before(w.again) {
		return 0, true
	}
	if w.said.MayAsk(family, -1) {
		return 0, false
	}
	return w.dueLocked()
}

// inMaintenance is the error of a maintenance of the server's in err; nil for any other.
func inMaintenance(err error) *lantern.ProblemError {
	var said *lantern.ProblemError
	if errors.As(err, &said) && errors.Is(said, lantern.ErrInMaintenance) {
		return said
	}
	return nil
}

// Maintenance is the server's maintenance (SPEC.md § 4.4), planned or under way, as it last said; nil without one. Its
// fields are the ones it may give: show End as a hope and Text as plain text (L-4.4-14). Do not change it.
func (c *Client) Maintenance() *lantern.Maintenance {
	said, _ := c.waiting.last()
	return said
}

// HandshakeDue is how long before Handshake is to be called again because of a maintenance, by an application that shows
// it: 0 when it is time, false when nothing asks for it. Calls that wait do it by themselves.
func (c *Client) HandshakeDue() (time.Duration, bool) { return c.waiting.due() }

// notWaited is enter's seen for a call that has not waited.
const notWaited = -1

// enter comes before a call of family: lantern.ErrInMaintenance when it waits (L-4.4-16); the handshake first when it is
// time, once for all that waits (L-4.4-17). seen: the call waited since that reading (waiting.last).
func (c *Client) enter(ctx context.Context, family string, seen int) error {
	if _, held := c.waiting.holds(family); !held && seen == notWaited {
		return nil
	}
	select {
	case c.asking <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.asking }()
	_, reads := c.waiting.last()
	if left, held := c.waiting.holds(family); reads == seen || held && left == 0 {
		if _, err := c.Handshake(ctx); err != nil {
			return err
		}
	}
	if _, held := c.waiting.holds(family); held {
		return c.heldBack()
	}
	return nil
}

// heldBack is the error of a call that waits for the end of a maintenance, without asking the server.
func (c *Client) heldBack() *lantern.ProblemError {
	said := lantern.Maintenance{Active: true, Open: []string{}}
	if last, _ := c.waiting.last(); last != nil {
		said = *last
	}
	left, _ := c.waiting.due()
	retry := min(max(int64((left+time.Second-1)/time.Second), 1), lantern.MaintenanceRetryLimit)
	said.Retry = &retry
	kind, title := "https://lantern.boreale.dev/errors/maintenance", "Maintenance"
	e := &lantern.ProblemError{
		Status: http.StatusServiceUnavailable, Code: "maintenance", Detail: title, RetryAfter: int(retry), Maintenance: &said,
		Problem: &lantern.Problem{Schema: lantern.Schema, Type: &kind, Title: &title, Status: http.StatusServiceUnavailable,
			Code: "maintenance", Detail: said.Text, Maintenance: &said},
		Headers: map[string]string{"Date": c.now().UTC().Format(http.TimeFormat), "Retry-After": strconv.FormatInt(retry, 10)},
		Kind:    lantern.ErrInMaintenance,
	}
	if said.Text != nil {
		e.Detail = lantern.Printable(*said.Text, lantern.DetailLimit)
	}
	return e
}

// refusal is the error of an answer of the server's own; its maintenance, or this device's place, is kept when it says one. A mirror's or a
// peer's is never the server's.
func (c *Client) refusal(status int, body []byte, h http.Header) *lantern.ProblemError {
	err := lantern.NewProblemError(status, body, flat(h))
	if errors.Is(err, lantern.ErrInMaintenance) {
		c.waiting.keep(err.Maintenance)
	}
	if errors.Is(err, lantern.ErrQueued) {
		c.line.said(err.Queue)
	}
	return err
}

// waitOver waits for the end of the maintenance that stopped the file at address, as Options.OnMaintenance says; its
// error otherwise. A server that is off meanwhile is waited for too.
func (c *Client) waitOver(ctx context.Context, sha, address string, said *lantern.ProblemError) error {
	family := c.fileFamily(address)
	for c.onMaintenance != nil && c.onMaintenance(said.Maintenance) {
		_, seen := c.waiting.last()
		due := func() bool { left, held := c.waiting.holds(family); return held && left == 0 }
		late := due() // it did not answer: a whole wait again
		for left := time.Duration(said.RetryAfter) * time.Second; left > 0; left -= time.Second {
			if _, reads := c.waiting.last(); reads != seen || !late && due() {
				break // an event may say meanwhile that it is over
			}
			if c.onPace != nil {
				c.onPace(Heard{SHA256: sha, Source: fromServer, Wait: left})
			}
			if err := c.sleep(ctx, min(left, time.Second)); err != nil {
				return err
			}
		}
		err := c.enter(ctx, family, seen)
		if err == nil {
			return nil
		}
		again := inMaintenance(err)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case again != nil:
			said = again
		case errors.Is(err, lantern.ErrPinMismatch):
			return err
		case errors.Is(err, lantern.ErrTransport), errors.Is(err, lantern.ErrUnexpectedResponse), errors.Is(err, lantern.ErrServer),
			errors.Is(err, lantern.ErrSlowDown):
		default:
			return err
		}
	}
	return said
}

// familyOf is the family of a call.
func (c *Client) familyOf(k *call) string {
	switch {
	case k.wellKnown:
		return ""
	case k.rawURL == "":
		return lantern.FamilyOfRoute(k.path, k.query.Has("wait"))
	case k.file:
		return c.fileFamily(k.rawURL)
	}
	return c.family(k.rawURL)
}

// family is the family of an address of the server's, "" for one that no maintenance closes or of another host.
func (c *Client) family(address string) string {
	c.mu.Lock()
	base := c.base
	c.mu.Unlock()
	u, err := url.Parse(address)
	if err != nil || base == "" {
		return ""
	}
	if o, err := lantern.OriginOf(address); err != nil || o != c.origin {
		return ""
	}
	below, ok := strings.CutPrefix(u.Path, base+"/v1/")
	if !ok {
		return ""
	}
	return lantern.FamilyOfRoute(below, u.Query().Has("wait"))
}

// fileFamily is the family of the address a document gives for a file: `library` for one that is not below the base.
func (c *Client) fileFamily(address string) string {
	target, err := c.onOrigin(address, "a file")
	if err != nil {
		return "" // refused when it is asked
	}
	if family := c.family(target); family != "" {
		return family
	}
	return "library"
}
