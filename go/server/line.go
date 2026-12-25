// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// The line for a server's files (SPEC.md § 25): what Options.Queue asks.

// LineCaller is who asks.
type LineCaller struct {
	// Key names its device, and holds no address nor token: it can be kept, and given to Server.TurnCame.
	Key string
	// Account is whose places are served in turn (L-25.3-3), and DeviceID the paired device's: empty for a caller without
	// a token.
	Account, DeviceID string
	// Address is the caller's network address, as PaceQuery's.
	Address string
}

// LineFile is what it asks for: a file, the Length bytes of it to be sent, and whether its client can wait.
type LineFile struct {
	SHA256       string
	Size, Length int64
	CanWait      bool
}

// FileLine is an application's line. A server whose bytes are too few for all who want them serves some at a good speed,
// while the others wait and are told where they stand. Who waits, for how long and who goes first are the application's:
// the server decides nothing. It asks before it sends the bytes of an app or of a homebrew, says what it was told, and is
// told by Server.TurnCame that a turn has come.
//
// What the application sees to:
//
//   - A device has one place, whatever it opens: LineCaller.Key names it (L-25.3-1).
//   - CanWait is false for a client older than the line. It takes its place like another, but is never told: the bytes are
//     sent, and holding them back until its turn is the application's, around the answer's body, as for the pace
//     (L-25.1-5, Pacer). So is knowing when an answer ended.
//   - An answer that began goes on to its end (L-25.1-6). Keep holds a place whose device is silent, and a maintenance does
//     not count in it (L-25.3-4, L-25.3-6): Server.Maintenance says when there is one.
//   - Nothing of the others is told but Position and Wait (L-25.1-9, L-25.4-5). Passes is the account's own.
//
// A *Problem it returns is the answer. When Place fails otherwise, the failure goes to Options.OnError and the file is
// sent. It is called from several goroutines.
type FileLine interface {
	// Place is asked when a device wants the bytes of a file, which takes a place when it has to wait: nil when they are
	// sent now.
	Place(ctx context.Context, caller LineCaller, file LineFile) (*lantern.QueuePlace, error)
	// Look is where a device stands. It takes no place, and keeps the one it has (L-25.2-2).
	Look(ctx context.Context, caller LineCaller) (*lantern.QueuePlace, error)
	// Leave gives its place or its turn back, if it has one.
	Leave(ctx context.Context, caller LineCaller) error
	// UsePass has its place go before the others, for one of its account's passes, and none when it does already
	// (L-25.4-1). nil when it has no place, when its turn has come, or when no pass is left.
	UsePass(ctx context.Context, caller LineCaller) (*lantern.QueuePlace, error)
}

// Queue is the line for files, Options.Queue; nil without one.
func (s *Server) Queue() FileLine {
	if line := s.queue.Load(); line != nil {
		return *line
	}
	return nil
}

// SetQueue changes the line for files while the server runs; nil for none.
func (s *Server) SetQueue(line FileLine) {
	if line == nil {
		s.queue.Store(nil)
		return
	}
	s.queue.Store(&line)
}

// TurnCame says that a turn has come for a device, the Key of its LineCaller, and waits hold seconds for it (10 to 600): it
// learns it by the event `turn` (SPEC.md § 18.2), when it listens, and asks for its file again without waiting. It does
// nothing without Options.Events.
func (s *Server) TurnCame(key string, hold int) error {
	if hold < lantern.QueueHoldLeast || hold > lantern.QueueHoldMost {
		return fmt.Errorf("lantern: hold is %d to %d seconds (SPEC.md § 18.2)", lantern.QueueHoldLeast, lantern.QueueHoldMost)
	}
	s.emit("turn", map[string]any{"schema": lantern.Schema, "hold": hold, "key": key}, "", "", "")
	return nil
}

// turnFor is what a device is told of a turn: its own alone, without the key.
func turnFor(key string, rec *StoredEvent) (map[string]any, bool) {
	if said, _ := rec.Data["key"].(string); said != key {
		return nil, false
	}
	return map[string]any{"schema": lantern.Schema, "hold": rec.Data["hold"]}, true
}

// lineCaller is who the line knows a caller by: its device, else its token, else the address it calls from (§ 25.2).
func (s *Server) lineCaller(r *http.Request, c *caller) LineCaller {
	address, _ := s.callerAddr(r)
	who := LineCaller{Account: c.name, DeviceID: c.deviceID, Address: address}
	if c.deviceID != "" {
		who.Key = "d:" + c.deviceID
	} else {
		sum := sha256.Sum256([]byte(s.uid + " " + s.streamKey(r)))
		who.Key = "h:" + hex.EncodeToString(sum[:16])
	}
	return who
}

// inLine asks the line before the length bytes of a file: the 503 that says its place to a client that can wait. slow: the
// caller waits, but its client cannot, and gets the bytes (L-25.1-5).
func (s *Server) inLine(r *http.Request, file File, length int64) (slow bool, refusal *Problem) {
	line := s.Queue()
	if line == nil {
		return false, nil
	}
	waits := lantern.CanWait(r.Header.Get(lantern.QueueHeader))
	place, err := askLine(r.Context(), line, s.lineCaller(r, callerOf(r)), LineFile{file.SHA256, file.Size, length, waits})
	if err != nil {
		var p *Problem
		if errors.As(err, &p) {
			return false, p
		}
		s.failed(r, err)
		return false, nil
	}
	if place == nil || place.State != lantern.QueueWaiting {
		return false, nil
	}
	if waits {
		return false, queued(place)
	}
	return true, nil
}

// askLine calls the application's line, whose panic costs no file either.
func askLine(ctx context.Context, line FileLine, caller LineCaller, file LineFile) (place *lantern.QueuePlace, err error) {
	defer func() {
		if v := recover(); v != nil {
			place, err = nil, fmt.Errorf("panic: %v", v)
		}
	}()
	return line.Place(ctx, caller, file)
}

// placeDocument is what is said of a place (SPEC.md § 25.1, § 25.2): only what goes with its state and is of its form. A
// place that waits always has its retry and its keep, twice as long at least.
func placeDocument(place *lantern.QueuePlace) (*lantern.QueuePlace, error) {
	said := lantern.ReadPlace(place)
	if said == nil {
		state := "none"
		if place != nil {
			state = strconv.Quote(place.State)
		}
		return nil, fmt.Errorf("lantern: the state of a place is free, full, waiting or turn, not %s", state)
	}
	if said.State == lantern.QueueWaiting {
		*said.Keep = max(*said.Keep, 60, 2**said.Retry)
	}
	if said.Priority != nil && !*said.Priority {
		said.Priority = nil
	}
	return said, nil
}

// queued is the answer to a client that waits (L-25.1-2).
func queued(place *lantern.QueuePlace) *Problem {
	said, _ := placeDocument(place) // it waits: never an error
	p := NewProblem(http.StatusServiceUnavailable, "queued", "Others are served first. It begins by itself when its turn comes.")
	p.Title, p.Queue = "Waiting for its turn", said
	p.Header = http.Header{"Retry-After": {strconv.FormatInt(*said.Retry, 10)}, lantern.PaceHeader: {lantern.PaceBusy}, "Cache-Control": {"no-store"}}
	return p
}

// handleQueue is GET and DELETE <base>/v1/queue: where the caller's device stands, and giving its place back.
func (s *Server) handleQueue(w http.ResponseWriter, r *http.Request) *Problem {
	line := s.Queue()
	if line == nil {
		return NotFound("This server does not offer it.")
	}
	if _, p := query(r); p != nil {
		return p
	}
	who := s.lineCaller(r, callerOf(r))
	if r.Method == http.MethodDelete {
		if err := line.Leave(r.Context(), who); err != nil {
			return s.fail(r, err)
		}
		w.Header().Set("Cache-Control", "no-store")
		return noContent(w, r)
	}
	place, err := line.Look(r.Context(), who)
	if err != nil {
		return s.fail(r, err)
	}
	return s.sayPlace(w, r, place)
}

// handleQueuePass is PUT <base>/v1/queue/pass.
func (s *Server) handleQueuePass(w http.ResponseWriter, r *http.Request) *Problem {
	line := s.Queue()
	if line == nil {
		return NotFound("This server does not offer it.")
	}
	if _, p := query(r); p != nil {
		return p
	}
	place, err := line.UsePass(r.Context(), s.lineCaller(r, callerOf(r)))
	if err != nil {
		return s.fail(r, err)
	}
	if place == nil {
		return NewProblem(409, "conflict", "This device has no place to put forward, or no pass is left.")
	}
	return s.sayPlace(w, r, place)
}

func (s *Server) sayPlace(w http.ResponseWriter, r *http.Request, place *lantern.QueuePlace) *Problem {
	said, err := placeDocument(place)
	if err != nil {
		return s.fail(r, err)
	}
	said.Schema = ptr(int64(lantern.Schema))
	w.Header().Set("Cache-Control", "no-store") // it is of the moment (L-25.2-4)
	s.writeJSON(w, r, http.StatusOK, said)
	return nil
}
