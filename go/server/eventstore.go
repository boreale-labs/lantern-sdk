// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"maps"
	"slices"
	"sort"
	"sync"
)

// StoredEvent is an event as a server keeps it (SPEC.md § 18): what happened, and who may be told of it.
type StoredEvent struct {
	// Seq is its number: 1 for the first, one more for each. The store gives it.
	Seq int64
	// ID is its id on a stream, a token of /v1/changes made from Seq (L-18.1-1).
	ID    string
	Event string
	// Data is a JSON object. A store that writes it down may give it back as encoding/json reads one, a number being
	// a json.Number.
	Data map[string]any
	// Scope is the scope it asks for. User is the account it is about, Platform and TitleID the title: empty for none.
	Scope, User, Platform, TitleID string
	// Changes are those of the library, for the event `library`.
	Changes []LibraryChange
}

// EventStore is where a server keeps its events (EventOptions.Store). MemoryEvents holds them in memory; package
// sqlitestore keeps them in a file. It is safe from several goroutines.
type EventStore interface {
	// Epoch names this sequence of events, and never changes: an id given in another one is too old.
	Epoch() string
	// State is the number of the last event (0 before the first), and the one up to which they were dropped.
	State(ctx context.Context) (last, floor int64, err error)
	// Add keeps an event under the next number, with the id that id makes of it, and drops all but the last keep ones.
	Add(ctx context.Context, event StoredEvent, keep int, id func(seq int64) string) error
	// After are the events after number seq, the oldest first; a *Problem 410 (Gone) when some of them were dropped.
	After(ctx context.Context, seq int64) ([]StoredEvent, error)
	// Forget erases what is kept about an account that is being deleted (L-5.7-7): its events, and what the others say of
	// it (StoredEvent.Without). No number changes, and none is given again.
	Forget(ctx context.Context, user string) error
}

// Without is the event as it is kept once the account user is deleted, and whether that changes it: a `message` told to
// several accounts holds each one's own counts, by its name.
func (e StoredEvent) Without(user string) (StoredEvent, bool) {
	if e.Event != "message" {
		return e, false
	}
	data, held := maps.Clone(e.Data), false // the one given may be being read
	for _, name := range []string{"unread", "unread_quiet"} {
		there := false
		switch counts := data[name].(type) {
		case map[string]int64: // as emitted
			data[name], there = withoutKey(counts, user)
		case map[string]any: // as read again from a file
			data[name], there = withoutKey(counts, user)
		}
		held = held || there
	}
	if held {
		e.Data = data
	}
	return e, held
}

func withoutKey[V any](m map[string]V, key string) (map[string]V, bool) {
	if _, there := m[key]; !there {
		return m, false
	}
	m = maps.Clone(m)
	delete(m, key)
	return m, true
}

// MemoryEvents is an EventStore in memory, which a server uses by default: an id does not outlive it.
type MemoryEvents struct {
	epoch string

	mu     sync.Mutex
	seq    int64
	floor  int64
	events []StoredEvent
}

// NewMemoryEvents is an empty store.
func NewMemoryEvents() *MemoryEvents { return &MemoryEvents{epoch: randomID("", 4)} }

// Epoch implements EventStore.
func (m *MemoryEvents) Epoch() string { return m.epoch }

// State implements EventStore.
func (m *MemoryEvents) State(context.Context) (last, floor int64, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq, m.floor, nil
}

// Add implements EventStore.
func (m *MemoryEvents) Add(_ context.Context, e StoredEvent, keep int, id func(seq int64) string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	e.Seq, e.ID = m.seq, id(m.seq)
	m.events = append(m.events, e)
	if cut := m.seq - int64(keep); cut > m.floor {
		m.floor = cut
		m.events = slices.Clone(m.events[m.upTo(cut):])
	}
	return nil
}

// After implements EventStore.
func (m *MemoryEvents) After(_ context.Context, seq int64) ([]StoredEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if seq < m.floor {
		return nil, eventsGone()
	}
	return slices.Clone(m.events[m.upTo(seq):]), nil
}

// upTo is how many events are of number seq or before.
func (m *MemoryEvents) upTo(seq int64) int {
	return sort.Search(len(m.events), func(i int) bool { return m.events[i].Seq > seq })
}

// Forget implements EventStore.
func (m *MemoryEvents) Forget(_ context.Context, user string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	var left []StoredEvent
	for _, e := range m.events {
		if e.User != user {
			e, _ = e.Without(user)
			left = append(left, e)
		}
	}
	m.events = left
	return nil
}

func eventsGone() *Problem {
	return Gone("This event id is too old for this server: read again, then connect without one.")
}
