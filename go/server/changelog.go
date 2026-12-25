// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"slices"
	"sync"
)

// Change is a change of a library, as its journal keeps it (SPEC.md § 6.4, § 7.3).
type Change struct {
	// Kind is `added` or `removed`, of the app whose id is Key, or `title`, of the title `<platform>/<title_id>`.
	Kind, Key, Platform string
}

// ChangeLog is where a MemoryLibrary records its changes (WithChangeLog). MemoryJournal holds them in memory; package
// sqlitestore keeps them in a file. It is safe from several goroutines.
type ChangeLog interface {
	// Epoch names this journal, and never changes: a `since` token of another one is too old.
	Epoch() string
	// State is the position of the last change (0 before the first), and the one up to which they were dropped.
	State(ctx context.Context) (last, floor int64, err error)
	// Record keeps a change at the next position, which it gives.
	Record(ctx context.Context, change Change) (position int64, err error)
	// Since are the changes of these kinds after position after, the oldest first, of a platform unless it is empty; a
	// *Problem 410 (Gone) when some were dropped.
	Since(ctx context.Context, after int64, kinds []string, platform string) ([]Change, error)
}

const defaultJournal = 10000

// MemoryJournal is a ChangeLog in memory.
type MemoryJournal struct {
	epoch string
	keep  int

	mu      sync.Mutex
	changes []Change // the last one is at position seq
	seq     int64
}

// NewMemoryJournal is an empty journal of the last keep changes (10000 when keep is 0).
func NewMemoryJournal(keep int) *MemoryJournal {
	if keep <= 0 {
		keep = defaultJournal
	}
	return &MemoryJournal{epoch: randomID("", 4), keep: keep}
}

// Epoch implements ChangeLog.
func (j *MemoryJournal) Epoch() string { return j.epoch }

func (j *MemoryJournal) floor() int64 { return j.seq - int64(len(j.changes)) }

// State implements ChangeLog.
func (j *MemoryJournal) State(context.Context) (last, floor int64, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.seq, j.floor(), nil
}

// Record implements ChangeLog.
func (j *MemoryJournal) Record(_ context.Context, change Change) (int64, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.seq++
	j.changes = append(j.changes, change)
	if extra := len(j.changes) - j.keep; extra > 0 {
		j.changes = slices.Clone(j.changes[extra:])
	}
	return j.seq, nil
}

// Since implements ChangeLog.
func (j *MemoryJournal) Since(_ context.Context, after int64, kinds []string, platform string) ([]Change, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if after < j.floor() {
		return nil, changesGone()
	}
	var out []Change
	for _, c := range j.changes[min(after-j.floor(), int64(len(j.changes))):] {
		if slices.Contains(kinds, c.Kind) && (platform == "" || c.Platform == platform) {
			out = append(out, c)
		}
	}
	return out, nil
}

func changesGone() *Problem { return Gone("Token too old for this server: read them all again.") }

// libraryJournal is a MemoryLibrary's log, whose methods that change the library answer no error: a change the log
// refused (a full disk) waits here, and is recorded before anything else is, or is read. Until then, reading the changes
// fails, rather than leave one out.
type libraryJournal struct {
	log ChangeLog

	mu          sync.Mutex
	waiting     []Change
	last, floor int64 // as the log last said
}

func (j *libraryJournal) record(c Change) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.waiting = append(j.waiting, c)
	_ = j.flush() // told by the next read
}

func (j *libraryJournal) flush() error {
	for len(j.waiting) > 0 {
		position, err := j.log.Record(context.Background(), j.waiting[0])
		if err != nil {
			return err
		}
		j.last, j.waiting = position, j.waiting[1:]
	}
	return nil
}

// state is where the log stands, or stood when it last answered.
func (j *libraryJournal) state() (last, floor int64) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.flush() == nil {
		if last, floor, err := j.log.State(context.Background()); err == nil {
			j.last, j.floor = last, floor
		}
	}
	return j.last, j.floor
}

// position is that of the last change recorded or read, without asking the log.
func (j *libraryJournal) position() int64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.last
}

func (j *libraryJournal) since(ctx context.Context, after int64, kinds []string, platform string) ([]Change, error) {
	j.mu.Lock()
	err := j.flush()
	j.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return j.log.Since(ctx, after, kinds, platform)
}
