// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"io"
	"net/http"
	"sync"
)

// underway is what is being done with what the accounts have, so that what a deleted account leaves is erased after it.
//
// A request reads its token, then writes. An account deleted in between would leave what the request writes to whoever
// is given its name next (L-5.7-7). So the account goes first, which no request that starts later passes; then settle
// waits for those that had started, and only then is what is kept of it erased.
type underway struct {
	mu sync.Mutex
	// settled counts the deletions: what was put aside over one reads its token again.
	settled uint64
	open    map[*work]struct{}
}

// work is something that reads whether an account is there, then writes for it. Nothing holds it back.
type work struct {
	of      *underway
	settled uint64
	done    chan struct{} // closed when it ends or is put aside; nil while it is not open
	over    bool
}

func (u *underway) begin() *work {
	w := &work{of: u}
	u.mu.Lock()
	defer u.mu.Unlock()
	w.openLocked()
	return w
}

func (w *work) openLocked() {
	if w.of.open == nil {
		w.of.open = map[*work]struct{}{}
	}
	w.settled, w.done = w.of.settled, make(chan struct{})
	w.of.open[w] = struct{}{}
}

func (w *work) closeLocked() {
	if w.done != nil {
		close(w.done)
		w.done = nil
		delete(w.of.open, w)
	}
}

// end is for good, and may be called again.
func (w *work) end() {
	w.of.mu.Lock()
	defer w.of.mu.Unlock()
	w.over = true
	w.closeLocked()
}

// aside runs wait, which is as long as a client makes it, without keeping a deletion waiting. It reports whether the
// account may have been deleted meanwhile.
func (w *work) aside(wait func()) bool {
	w.of.mu.Lock()
	before := w.settled
	w.closeLocked()
	w.of.mu.Unlock()
	wait()
	w.of.mu.Lock()
	defer w.of.mu.Unlock()
	if w.over {
		return false
	}
	w.openLocked()
	return w.settled != before
}

// settle returns once all the work open now has ended or was put aside; what starts meanwhile is let be.
func (u *underway) settle(ctx context.Context) error {
	u.mu.Lock()
	u.settled++
	before := make([]chan struct{}, 0, len(u.open))
	for w := range u.open {
		before = append(before, w.done)
	}
	u.mu.Unlock()
	for _, done := range before {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// workKey holds the work that a request is, in its context.
type workKey struct{}

// endWork ends the work that the request is, before what waits: a long poll, a stream, the deletion of an account.
func endWork(r *http.Request) {
	if w, ok := r.Context().Value(workKey{}).(*work); ok {
		w.end()
	}
}

// begin makes the request work under way, until end or the first byte of its answer: it is read at the client's pace.
func (s *Server) begin(w http.ResponseWriter, r *http.Request) (_ *http.Request, end func()) {
	doing := s.underway.begin()
	if rw, ok := w.(*responseWriter); ok {
		rw.answering = doing.end
	}
	r = r.WithContext(context.WithValue(r.Context(), workKey{}, doing))
	if r.Body != nil && r.Body != http.NoBody {
		r.Body = &workBody{ReadCloser: r.Body, work: doing, still: func() error {
			if _, p := s.account(r); p != nil {
				return p
			}
			return nil
		}}
	}
	return r, doing.end
}

// workBody is the body of a request under way: it comes at the client's pace, so the work is put aside while it does.
type workBody struct {
	io.ReadCloser
	work *work
	// still is an error when the caller's token is no longer one.
	still func() error
}

func (b *workBody) Read(p []byte) (n int, err error) {
	if b.work.aside(func() { n, err = b.ReadCloser.Read(p) }) {
		if gone := b.still(); gone != nil {
			return 0, gone
		}
	}
	return n, err
}

// remains is whether something may still be kept for user: not for an account deleted meanwhile (L-5.7-7).
func (s *Server) remains(ctx context.Context, user string) (bool, error) {
	if s.accounts == nil {
		return true, nil
	}
	found, err := s.accounts.User(ctx, user)
	return found != nil, err
}
