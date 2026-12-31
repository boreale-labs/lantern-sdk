// SPDX-License-Identifier: MIT

package lantern

import (
	"encoding/json"
	"math"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A server's maintenance, as a client reads it (SPEC.md § 4.4, vectors/maintenance.json).
//
// A maintenance is no failure: the app shows the library it keeps, says until when (End, no promise) in the server's own
// words (Text, as plain text), and forgets nothing: no token, no pinned key, no queue (L-4.4-15).
//
//	if now := c.Maintenance(); now != nil && now.Active { banner(now.Text, now.End) }
//
// client.Client does the rest: it calls no family that waits before the server said so, reads the handshake again first,
// once for all that waits, and takes downloads up where they stopped.

const (
	// MaintenanceRetry is a maintenance's Retry when one under way gives none this library reads, in seconds, and
	// MaintenanceRetryLimit the longest one.
	MaintenanceRetry      = 600
	MaintenanceRetryLimit = 3600
	// MaintenanceTextLimit is the most its Text holds, in bytes, and MaintenanceOpenLimit the families of its Open.
	MaintenanceTextLimit = 512
	MaintenanceOpenLimit = 32
)

var maintenanceTime = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$`)

// maintenanceMoment is the time text says; false when it is not one of the protocol's, or of no day.
func maintenanceMoment(text *string) (time.Time, bool) {
	if text == nil || !maintenanceTime.MatchString(*text) {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, *text)
	return at, err == nil
}

// ReadMaintenance is what a client reads of a document's `maintenance`, now by the server's clock: nil when it is absent
// or cannot be read, and without the fields that are not of their form, an End that is past included (L-4.4-14). One
// under way always has its Open and its Retry.
func ReadMaintenance(said *Maintenance, now time.Time) *Maintenance {
	if said == nil {
		return nil
	}
	start, starts := maintenanceMoment(said.Start)
	if !starts && !said.Active {
		return nil
	}
	out := &Maintenance{Active: said.Active}
	if starts {
		out.Start = said.Start
	}
	if end, ends := maintenanceMoment(said.End); ends && end.After(now) && (!starts || end.After(start)) {
		out.End = said.End
	}
	if said.Text != nil && *said.Text != "" && len(*said.Text) <= MaintenanceTextLimit {
		out.Text = said.Text
	}
	if said.Active {
		out.Open = []string{}
		if len(said.Open) <= MaintenanceOpenLimit {
			out.Open = append(out.Open, said.Open...)
		}
		retry := int64(MaintenanceRetry)
		if said.Retry != nil && *said.Retry >= 1 && *said.Retry <= MaintenanceRetryLimit {
			retry = *said.Retry
		}
		out.Retry = &retry
	}
	return out
}

// RetryAfter is how long after it was read the server is asked again: Retry, or ten minutes without one.
func (m *Maintenance) RetryAfter() time.Duration {
	if m == nil || m.Retry == nil {
		return MaintenanceRetry * time.Second
	}
	return time.Duration(*m.Retry) * time.Second
}

// MayAsk is whether a client may call a route of family, waited after it read m, without its user asking (L-4.4-16). m
// is what ReadMaintenance gave, nil included.
func (m *Maintenance) MayAsk(family string, waited time.Duration) bool {
	return m == nil || !m.Active || slices.Contains(m.Open, family) || waited >= m.RetryAfter()
}

// MaintenanceWait is how long to wait, once the event `maintenance` came, before the handshake is read again: drawn at
// random over its `spread` in seconds, as its document gives it (SPEC.md § 18.2), so that a server's consoles do not all
// come at once.
func MaintenanceWait(spread any) time.Duration {
	seconds := math.NaN()
	switch n := spread.(type) {
	case json.Number:
		if f, err := n.Float64(); err == nil {
			seconds = f
		}
	case float64:
		seconds = n
	case int64:
		seconds = float64(n)
	case int:
		seconds = float64(n)
	}
	if seconds != math.Trunc(seconds) || !(seconds >= 0 && seconds <= MaintenanceRetryLimit) {
		seconds = 60
	}
	return time.Duration(rand.Float64() * seconds * float64(time.Second))
}

// routeFamilies is the family of a route's first segment below <base>/v1/.
var routeFamilies = func() map[string]string {
	all := map[string]string{
		"apps": "library", "files": "library", "grants": "peers", "chunks": "deltas", "media": "titles", "uploads": "saves",
		"app-backups": "app_backups",
	}
	for _, own := range []string{"changes", "events", "sync", "titles", "homebrew", "sections", "cheats", "saves", "telemetry",
		"requests", "account", "messages", "pickups", "queue", "offline", "groups", "pairing", "admin"} {
		all[own] = own
	}
	return all
}()

// FamilyOfRoute is the family of a route, by its path below <base>/v1/; "" for one that no maintenance closes (the
// handshake, the server's icon) or that this library does not know. waits: changes asked with `wait`, a long poll.
func FamilyOfRoute(route string, waits bool) string {
	first, _, _ := strings.Cut(strings.TrimLeft(route, "/"), "/")
	if first == "changes" && waits {
		return "events"
	}
	return routeFamilies[first]
}
