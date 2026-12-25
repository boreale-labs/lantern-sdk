// SPDX-License-Identifier: MIT

package client

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The line for the server's files (SPEC.md § 25): where this device stands in it, when it may ask for a file again, and
// which of the downloads that wait does it for all.

// lineLook is how long a download that waits sleeps before it looks again: the event `turn` may come meanwhile, or
// another download have asked for all.
const lineLook = time.Second

// taker is a download that may wait in the line, known by its address.
type taker struct{ _ byte }

// line is what the server said of this device's place. It is safe for concurrent use.
type line struct {
	clock func() time.Time

	mu      sync.Mutex
	place   *lantern.QueuePlace // as the server last said; nil when nothing makes it wait
	reads   int                 // how many times it was read: a download sees that another one read it since
	waiting int                 // how many downloads wait
	told    bool                // the event `turn` came: a file may be asked for now
	again   time.Time
	asker   *taker // the download that asks for all
}

// said is told what the server just said.
func (l *line) said(place *lantern.QueuePlace) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.place, l.told = place, false
	l.reads++
	if place != nil && place.State == lantern.QueueWaiting {
		l.again = l.clock().Add(place.RetryAfter())
	}
	if place == nil || place.State != lantern.QueueFull { // when all would wait again, one asks first
		l.asker = nil
	}
}

func (l *line) turnCame() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.told = true
}

func (l *line) last() *lantern.QueuePlace {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.place
}

// standing is what a download that waits sees of the line at one time.
type standing struct {
	place *lantern.QueuePlace
	reads int
	told  bool
	left  time.Duration
}

// look comes before who asks for a file: false when it may, else the time until it looks again. 0 when it is the one that
// asks now, for all that wait (L-25.5-3), until said, served or release.
func (l *line) look(who *taker) (standing, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := standing{l.place, l.reads, l.told, lineLook}
	if l.asker != nil && l.asker != who {
		return now, true
	}
	if l.place == nil || l.place.State != lantern.QueueWaiting {
		if l.place != nil && l.place.State == lantern.QueueFull {
			l.asker = who
		}
		return now, false
	}
	now.left = l.again.Sub(l.clock())
	if l.told || now.left <= 0 {
		now.left, l.asker = 0, who
	}
	return now, true
}

// served is told that the server sends who a file: nobody waits any more.
func (l *line) served(who *taker) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.asker != who && (l.place == nil || l.place.State == lantern.QueueWaiting) {
		return
	}
	l.place, l.told, l.asker = nil, false, nil
	l.reads++
}

// putOff is told that the server did not answer who asked for all: later, another time.
func (l *line) putOff(by time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.again, l.told, l.asker = l.clock().Add(by), false, nil
}

// release is told that who has done asking, whatever came of it.
func (l *line) release(who *taker) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.asker == who {
		l.asker = nil
	}
}

// waits counts a download that waits, or no longer does, and gives how many do.
func (l *line) waits(more int) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.waiting += more
	return l.waiting
}

// Place is where this device stands in the line for the server's files (SPEC.md § 25), as the server last said; nil when
// nothing makes it wait. Show Position and Wait, a hint in seconds, when they are there (Annex B.24). Do not change it.
func (c *Client) Place() *lantern.QueuePlace { return c.line.last() }

// QueuePlace asks where this device stands now, on a server that offers `queue` (SPEC.md § 25.2): lantern.QueueFree,
// QueueFull (a file asked now would wait), QueueWaiting or QueueTurn. It takes no place. nil for a state this library does
// not know.
func (c *Client) QueuePlace(ctx context.Context) (*lantern.QueuePlace, error) {
	return c.askLine(ctx, http.MethodGet, "/queue")
}

// UseQueuePass has this device's place go before the others, for one of the account's Passes: only when its user just
// asked for it, for this wait (L-25.5-8). Nothing is used when it has priority already; lantern.ErrConflict without a
// place, or without a pass left.
func (c *Client) UseQueuePass(ctx context.Context) (*lantern.QueuePlace, error) {
	return c.askLine(ctx, http.MethodPut, "/queue/pass")
}

// LeaveQueue gives this device's place, or its turn, back: a download was cancelled, or came from elsewhere (L-25.5-6).
func (c *Client) LeaveQueue(ctx context.Context) error {
	err := c.noContent(ctx, &call{method: http.MethodDelete, path: "/queue", what: "queue"})
	if err == nil {
		c.line.said(nil)
	}
	return err
}

func (c *Client) askLine(ctx context.Context, method, path string) (*lantern.QueuePlace, error) {
	resp, err := c.send(ctx, &call{method: method, path: path, what: "queue"}, lantern.MaxJSONDocument)
	if err != nil {
		return nil, err
	}
	if err := c.expect(resp, "queue", http.StatusOK); err != nil {
		return nil, err
	}
	said, err := read[lantern.QueuePlace](c, "queue", resp)
	if err != nil {
		return nil, err
	}
	place := lantern.ReadPlace(said)
	c.line.said(place)
	return place, nil
}

// queues is whether the server's file at address waits in its line as Options.OnQueue says.
func (c *Client) queues(address string) bool { return c.onQueue != nil && c.fileFamily(address) != "" }

// sayWaits adds to a request for the bytes of the file at address that this client can wait, when it can.
func (c *Client) sayWaits(h http.Header, address string) {
	if c.queues(address) {
		h.Set(lantern.QueueHeader, lantern.QueueCanWait)
	}
}

// waitTurn comes before the bytes of the file at address are asked of the server: it waits until this device may ask
// (L-25.5-2), however long, Options.OnQueue told of each place it is given. left: that said to stop, and the error is
// lantern.ErrQueued. away: others may give the file, and a server that does not answer is not waited for. One download asks for all (L-25.5-3): who, until the answer came or line.release.
func (c *Client) waitTurn(ctx context.Context, who *taker, sha, address string, away bool) (left bool, err error) {
	if !c.queues(address) {
		return false, nil
	}
	c.line.waits(1)
	defer c.line.waits(-1)
	seen := -1
	for {
		now, held := c.line.look(who)
		if !held {
			return false, nil
		}
		if now.place != nil && now.place.State == lantern.QueueWaiting && now.reads != seen {
			seen = now.reads
			if !c.onQueue(now.place) {
				if c.line.waits(0) <= 1 { // nobody else waits
					_ = c.LeaveQueue(ctx)
				}
				return true, notQueued(now.place)
			}
		}
		if now.left > 0 {
			if c.onPace != nil {
				c.onPace(Heard{SHA256: sha, Source: fromServer, Wait: now.left})
			}
			if err := c.sleep(ctx, min(now.left, lineLook)); err != nil {
				return false, err
			}
			continue
		}
		if now.told {
			return false, nil
		}
		if _, err := c.QueuePlace(ctx); err != nil {
			switch {
			case ctx.Err() != nil:
				return false, ctx.Err()
			case errors.Is(err, lantern.ErrInMaintenance), errors.Is(err, lantern.ErrPinMismatch):
				return false, err
			case errors.Is(err, lantern.ErrTransport), errors.Is(err, lantern.ErrServer), errors.Is(err, lantern.ErrSlowDown):
				if away && !errors.Is(err, lantern.ErrSlowDown) {
					return false, err
				}
				after := lantern.QueueRetry
				var said *lantern.ProblemError
				if errors.As(err, &said) {
					after = min(max(after, said.RetryAfter), 3600)
				}
				c.line.putOff(time.Duration(after) * time.Second)
			default:
				return false, nil // the file's own answer will say
			}
		}
	}
}

// notQueued is the error of a file whose application chose not to wait for its turn, without asking the server.
func notQueued(place *lantern.QueuePlace) *lantern.ProblemError {
	kind, title := "https://lantern.boreale.dev/errors/queued", "Waiting for its turn"
	return &lantern.ProblemError{
		Status: http.StatusServiceUnavailable, Code: "queued", Detail: title, RetryAfter: int(place.RetryAfter() / time.Second), Queue: place,
		Problem: &lantern.Problem{Schema: lantern.Schema, Type: &kind, Title: &title, Status: http.StatusServiceUnavailable, Code: "queued", Queue: place},
		Kind:    lantern.ErrQueued,
	}
}
