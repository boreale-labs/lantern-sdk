// SPDX-License-Identifier: MIT

package lantern

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// The line for a server's files, as a client reads it (SPEC.md § 25, vectors/queue.json).
//
// A server that cannot send its files to everyone at a good speed has some devices wait, and tells each its place. It is
// no failure: the download begins by itself when its turn comes.
//
//	client.Options{OnQueue: func(place *lantern.QueuePlace) bool {
//		screen.Waiting(place.Position, place.Wait) // "4th in line, about 6 minutes"
//		return !screen.Cancelled()
//	}}
//
// Without OnQueue the server is not told that this client can wait, and sends the bytes slowly while others wait. The
// server's side is server.FileLine.

const (
	// QueueHeader is the header by which a client says that it can wait its turn, and QueueCanWait its value.
	QueueHeader  = "Lantern-Queue"
	QueueCanWait = "?1"
	// QueueRetry is the seconds before a client asks again, when an answer does not say.
	QueueRetry = 60
	// QueueHoldLeast and QueueHoldMost bound how long a turn waits for its device, in seconds (the event `turn`, SPEC.md
	// § 18.2).
	QueueHoldLeast = 10
	QueueHoldMost  = 600
)

// The states of a QueuePlace: a file asked now is sent, or would wait; this device waits, or its turn has come.
const (
	QueueFree    = "free"
	QueueFull    = "full"
	QueueWaiting = "waiting"
	QueueTurn    = "turn"
)

// queueYes is an Item of RFC 9651 that is a true boolean; its parameters, of which none is known, are passed over.
var queueYes = regexp.MustCompile(`^\?1 *(?:;[\x20-\x7e]*)?$`)

// CanWait is whether a request's Lantern-Queue says that its client can wait.
func CanWait(header string) bool { return queueYes.MatchString(strings.TrimSpace(header)) }

// ReadPlace is what a client reads of its place (L-25.5-5): nil when it is absent or of a state this library does not
// know, and without the fields that are not of their form or do not go with its state. A place that waits always has its
// Retry, its Keep and its Priority.
func ReadPlace(said *QueuePlace) *QueuePlace {
	if said == nil || !slices.Contains([]string{QueueFree, QueueFull, QueueWaiting, QueueTurn}, said.State) {
		return nil
	}
	return keptPlace(said, QueueRetry)
}

// readQueued is what a client reads of the `queue` of a 503 `queued`, whose Retry-After is retryAfter (0 without one): it
// always waits.
func readQueued(said *QueuePlace, retryAfter int) *QueuePlace {
	if said == nil || said.State != QueueWaiting {
		said = &QueuePlace{State: QueueWaiting}
	}
	if retryAfter < 1 {
		retryAfter = QueueRetry
	}
	return keptPlace(said, int64(retryAfter))
}

func keptPlace(said *QueuePlace, retry int64) *QueuePlace {
	within := func(n *int64, least, most int64) *int64 {
		if n == nil || *n < least || *n > most {
			return nil
		}
		kept := *n
		return &kept
	}
	out := &QueuePlace{State: said.State, Passes: within(said.Passes, 0, 1000)}
	if said.State == QueueFull || said.State == QueueWaiting {
		out.Position, out.Wait = within(said.Position, 1, 1_000_000), within(said.Wait, 0, 604_800)
	}
	if said.State == QueueWaiting {
		if out.Retry = within(said.Retry, 1, 300); out.Retry == nil {
			out.Retry = &retry
		}
		if out.Keep = within(said.Keep, 60, 86_400); out.Keep == nil {
			keep := 2 * *out.Retry
			out.Keep = &keep
		}
		first := said.Priority != nil && *said.Priority
		out.Priority = &first
	}
	return out
}

// RetryAfter is how long after it was read the server is asked again: Retry, or a minute without one.
func (p *QueuePlace) RetryAfter() time.Duration {
	if p == nil || p.Retry == nil {
		return QueueRetry * time.Second
	}
	return time.Duration(*p.Retry) * time.Second
}

// MayTake is whether a client may ask for a file's bytes, waited after it read p, what ReadPlace gave, nil included. told:
// the event `turn` came since (L-25.5-2).
func (p *QueuePlace) MayTake(waited time.Duration, told bool) bool {
	return p == nil || p.State != QueueWaiting || told || waited >= p.RetryAfter()
}
