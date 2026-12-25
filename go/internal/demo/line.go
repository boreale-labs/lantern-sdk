// SPDX-License-Identifier: MIT

package demo

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// A turn when others wait, a turn nobody uses, a turn that waits for its device, a place kept.
const (
	lineTurn = 20 * time.Minute
	lineIdle = 15 * time.Second
	lineHold = 60
	lineKeep = 900
)

type linePlace struct {
	account  string
	number   int // the order of arrival
	heard    time.Time
	priority bool
	held     time.Time // until when a turn waits for it
}

type lineSlot struct {
	began, used time.Time
	open        bool
}

// Asked is what a device asked of a Line.
type Asked struct {
	Key  string
	File server.LineFile
}

// Line is a server.FileLine in memory: what an application writes behind Options.Queue, after the reference server's
// (spec/server/line.py).
type Line struct {
	// Tell tells a turn, Server.TurnCame once the server is made; nil for nobody.
	Tell func(key string, hold int) error

	slots, passes int
	now           func() time.Time

	mu     sync.Mutex
	count  int
	places map[string]*linePlace
	turns  map[string]*lineSlot
	spent  map[string]int
	asked  []Asked
}

var _ server.FileLine = (*Line)(nil)

// NewLine is a line of slots turns, whose accounts have passes each; now is time.Now when nil.
func NewLine(slots, passes int, now func() time.Time) *Line {
	if now == nil {
		now = time.Now
	}
	return &Line{slots: slots, passes: passes, now: now, places: map[string]*linePlace{}, turns: map[string]*lineSlot{}, spent: map[string]int{}}
}

// Hold has somebody else take a turn.
func (l *Line) Hold() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.turns["somebody"] = &lineSlot{began: l.now(), used: l.now(), open: true}
}

// Free has them give it back.
func (l *Line) Free() {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.turns, "somebody")
	l.settle("")
}

// Asked is what the devices asked, and Places how many wait.
func (l *Line) Asked() []Asked {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.asked)
}

// Places is how many devices have a place.
func (l *Line) Places() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.places)
}

// Place implements server.FileLine.
func (l *Line) Place(_ context.Context, caller server.LineCaller, file server.LineFile) (*lantern.QueuePlace, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	key, now := caller.Key, l.now()
	l.asked = append(l.asked, Asked{key, file})
	if len(l.asked) > 1000 {
		l.asked = slices.Clone(l.asked[500:])
	}
	if l.turns[key] == nil {
		if l.places[key] == nil {
			l.count++
			l.places[key] = &linePlace{account: caller.Account, number: l.count}
		}
		l.places[key].heard = now
	}
	l.settle(key)
	if p := l.places[key]; p != nil && l.has(p) {
		delete(l.places, key)
		l.turns[key] = &lineSlot{began: now} // a real one waits for the answer's end
	}
	if turn := l.turns[key]; turn != nil {
		turn.used = now
		return nil, nil
	}
	return l.said(caller), nil
}

// Look implements server.FileLine.
func (l *Line) Look(_ context.Context, caller server.LineCaller) (*lantern.QueuePlace, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.look(caller), nil
}

func (l *Line) look(caller server.LineCaller) *lantern.QueuePlace {
	if p := l.places[caller.Key]; p != nil {
		p.heard = l.now()
	}
	l.settle(caller.Key)
	return l.said(caller)
}

// Leave implements server.FileLine.
func (l *Line) Leave(_ context.Context, caller server.LineCaller) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.places, caller.Key)
	delete(l.turns, caller.Key)
	l.settle("")
	return nil
}

// UsePass implements server.FileLine.
func (l *Line) UsePass(_ context.Context, caller server.LineCaller) (*lantern.QueuePlace, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	p := l.places[caller.Key]
	if p == nil || l.has(p) {
		return nil, nil
	}
	if !p.priority {
		if l.spent[caller.Account] >= l.passes {
			return nil, nil
		}
		l.spent[caller.Account]++
		p.priority = true
	}
	return l.look(caller), nil
}

// has is whether a turn waits for a place.
func (l *Line) has(p *linePlace) bool { return !p.held.IsZero() && !p.held.Before(l.now()) }

// order is the keys of those that wait, the first to be served first.
func (l *Line) order() []string {
	var keys []string
	for key, p := range l.places {
		if !l.has(p) {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		x, y := l.places[a], l.places[b]
		if x.priority != y.priority {
			if x.priority {
				return -1
			}
			return 1
		}
		return cmp.Compare(x.number, y.number)
	})
	return keys
}

func (l *Line) room() int {
	return l.slots - len(l.turns) - (len(l.places) - len(l.order()))
}

// settle ends the turns and the places that are over, and gives what is free to the next ones; asking is not told.
func (l *Line) settle(asking string) {
	now := l.now()
	for key, turn := range l.turns {
		if !turn.open && now.Sub(turn.used) > lineIdle || len(l.places) > 0 && now.Sub(turn.began) > lineTurn {
			delete(l.turns, key)
		}
	}
	for key, p := range l.places {
		if now.Sub(p.heard) > lineKeep*time.Second {
			delete(l.places, key)
		}
	}
	for _, key := range l.order() {
		if l.room() <= 0 {
			break
		}
		l.places[key].held = now.Add(lineHold * time.Second)
		if key != asking && l.Tell != nil {
			_ = l.Tell(key, lineHold)
		}
	}
}

func (l *Line) said(caller server.LineCaller) *lantern.QueuePlace {
	out := &lantern.QueuePlace{State: lantern.QueueTurn}
	if l.passes > 0 && caller.Account != "" {
		out.Passes = number(l.passes - l.spent[caller.Account])
	}
	p := l.places[caller.Key]
	first := p != nil && p.priority
	switch waiting := l.order(); {
	case l.turns[caller.Key] != nil || p != nil && l.has(p):
	case p != nil:
		out.State, out.Position = lantern.QueueWaiting, number(slices.Index(waiting, caller.Key)+1)
		out.Retry, out.Keep, out.Priority = number(10), number(lineKeep), &first
	case l.room() > 0:
		out.State = lantern.QueueFree
	default:
		out.State, out.Position = lantern.QueueFull, number(len(waiting)+1)
	}
	return out
}

func number(n int) *int64 {
	out := int64(n)
	return &out
}
