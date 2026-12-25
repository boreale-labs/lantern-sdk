// SPDX-License-Identifier: MIT

package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
)

// Events (SPEC.md § 18): what changed, pushed on a stream (Server-Sent Events) or read by long polling, to the
// callers that may see it.

// EventOptions are the limits of the events a server offers (Options.Events): zero values are the defaults.
type EventOptions struct {
	// Heartbeat is the seconds between two lines on a stream at most (`limits.heartbeat`: 5 to 60, default 15).
	Heartbeat int
	// Streams is how many streams a token holds at once (`limits.event_streams`, 1 or more, default 2); an
	// anonymous caller, an address.
	Streams int
	// Wait is the longest wait of a long poll in seconds (`limits.wait`: 30 to 300, default 60).
	Wait int
	// Keep is how many events are kept: an id older than the last Keep is gone, 410 (default 10000).
	Keep int
	// Lifetime is how long a stream stays open before the server ends it (default one hour); a client then
	// connects again with the last id it read.
	Lifetime time.Duration
	// Retry is the seconds a client waits before it connects again, which the stream and `shutdown` say
	// (default 5).
	Retry int
	// Store is where the events are kept: in memory by default. With one that keeps them (sqlitestore.OpenEvents) and
	// the same Options.Secret, a client resumes after a restart from the last id it read, and the processes that share
	// the store send each other's events.
	Store EventStore
	// Poll is how often Store is looked at for another process's events, while a stream or a long poll waits (default
	// 200 ms).
	Poll time.Duration
}

func (o EventOptions) withDefaults() (EventOptions, error) {
	if o.Heartbeat == 0 {
		o.Heartbeat = 15
	}
	if o.Streams == 0 {
		o.Streams = 2
	}
	if o.Wait == 0 {
		o.Wait = 60
	}
	if o.Keep == 0 {
		o.Keep = 10000
	}
	if o.Lifetime == 0 {
		o.Lifetime = time.Hour
	}
	if o.Retry == 0 {
		o.Retry = 5
	}
	if o.Poll == 0 {
		o.Poll = 200 * time.Millisecond
	}
	if o.Heartbeat < 5 || o.Heartbeat > 60 || o.Streams < 1 || o.Wait < 30 || o.Wait > 300 || o.Keep < 1 || o.Lifetime < 0 ||
		o.Retry < 1 || o.Retry > 3600 || o.Poll < 0 {
		return o, errors.New("lantern: events: Heartbeat is 5 to 60 seconds, Streams 1 or more, Wait 30 to 300 seconds, Retry 1 to 3600, Poll above 0 (SPEC.md § 18.4)")
	}
	return o, nil
}

// LibraryChange is something of a library that changed, for the event `library` (SPEC.md § 18.2): its family
// (`apps`, `titles`, `homebrew` or `cheats`), its platform, and what a rating cap reads it by: the title it is
// about, or its own ratings (a homebrew entry's).
type LibraryChange struct {
	Family, Platform, TitleID string
	Ratings                   []lantern.Rating
}

// ChangeSource is a library that tells the server of its changes, for the events: MemoryLibrary is one. The server
// calls OnChange once, at its start, with a function the library calls at each change, with the position of its
// journal after it (0 without a journal). The function does not call back into the library.
type ChangeSource interface {
	OnChange(listen func(position int64, changes []LibraryChange))
}

// eventScopes are the scopes each event asks for (SPEC.md § 18.2); `ready`, `maintenance` and `shutdown` go to every stream.
var eventScopes = map[string]string{
	"library": "library", "request": "requests", "save": "saves", "pairing": "admin", "sync": "sync.read",
	"message": "messages", "turn": "library",
}

// waitingEvent is an event the store has not kept yet, and what makes its id.
type waitingEvent struct {
	event StoredEvent
	id    func(seq int64) string
}

// hub gives the events to the store, and wakes the streams and the long polls.
type hub struct {
	opts   EventOptions
	store  EventStore
	shared bool // other processes may write to the store

	// An event that the store refused (a full disk) waits here, and is kept before anything else is, or is read: what it
	// tells of has happened. Until then, reading the events fails, rather than leave one out.
	writing sync.Mutex
	waiting []waitingEvent

	mu       sync.Mutex
	changed  chan struct{} // closed at each event, and replaced
	streams  map[string]int
	quiet    chan struct{} // closed when no stream is left, which ends the polling
	stopping chan struct{}
	stopOnce sync.Once
}

func newHub(opts EventOptions) *hub {
	h := &hub{opts: opts, store: opts.Store, shared: opts.Store != nil, changed: make(chan struct{}), streams: map[string]int{},
		stopping: make(chan struct{})}
	if h.store == nil {
		h.store = NewMemoryEvents()
	}
	return h
}

// emit keeps an event and wakes whoever waits; id makes its id from its sequence number.
func (h *hub) emit(e StoredEvent, id func(seq int64) string) {
	h.writing.Lock()
	h.waiting = append(h.waiting, waitingEvent{e, id})
	if extra := len(h.waiting) - h.opts.Keep; extra > 0 {
		h.waiting = slices.Clone(h.waiting[extra:])
	}
	_ = h.flushLocked() // told by the next read
	h.writing.Unlock()
	h.wake()
}

func (h *hub) flushLocked() error {
	for len(h.waiting) > 0 {
		if err := h.store.Add(context.Background(), h.waiting[0].event, h.opts.Keep, h.waiting[0].id); err != nil {
			return err
		}
		h.waiting = h.waiting[1:]
	}
	return nil
}

// wake wakes the streams and the long polls: an event, a token revoked, an account frozen.
func (h *hub) wake() {
	h.mu.Lock()
	defer h.mu.Unlock()
	close(h.changed)
	h.changed = make(chan struct{})
}

// wait is the channel closed at the next event or wake; take it before reading what follows a position, so
// that nothing falls between the two.
func (h *hub) wait() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.changed
}

// state is the last sequence number and the floor: the numbers at or below it are gone.
func (h *hub) state(ctx context.Context) (seq, floor int64, err error) {
	h.writing.Lock()
	err = h.flushLocked()
	h.writing.Unlock()
	if err != nil {
		return 0, 0, err
	}
	return h.store.State(ctx)
}

// after are the events after seq, up to the last.
func (h *hub) after(ctx context.Context, seq int64) ([]StoredEvent, error) {
	h.writing.Lock()
	err := h.flushLocked()
	h.writing.Unlock()
	if err != nil {
		return nil, err
	}
	return h.store.After(ctx, seq)
}

// forget erases the events of an account that is being deleted, those that wait included.
func (h *hub) forget(ctx context.Context, user string) error {
	h.writing.Lock()
	defer h.writing.Unlock()
	var left []waitingEvent
	for _, w := range h.waiting {
		if w.event.User != user {
			w.event, _ = w.event.Without(user)
			left = append(left, w)
		}
	}
	h.waiting = left
	return h.store.Forget(ctx, user)
}

// poll wakes the streams and the long polls at another process's events, until quiet is closed.
func (h *hub) poll(quiet <-chan struct{}) {
	tick := time.NewTicker(h.opts.Poll)
	defer tick.Stop()
	seen := int64(-1)
	for {
		select {
		case <-quiet:
			return
		case <-tick.C:
		}
		if seq, _, err := h.state(context.Background()); err == nil && seq != seen {
			seen = seq
			h.wake()
		}
	}
}

// take reserves a stream's slot for key; false beyond the limit.
func (h *hub) take(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streams[key] >= h.opts.Streams {
		return false
	}
	if h.shared && len(h.streams) == 0 {
		h.quiet = make(chan struct{})
		go h.poll(h.quiet)
	}
	h.streams[key]++
	return true
}

func (h *hub) release(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.streams[key] <= 1 {
		delete(h.streams, key)
	} else {
		h.streams[key]--
	}
	if h.shared && len(h.streams) == 0 {
		close(h.quiet)
	}
}

func (h *hub) stop() { h.stopOnce.Do(func() { close(h.stopping) }) }

// eventToken is a token of /v1/changes (kind "s") that is also an event's id (L-18.1-1): a journal's position, and the
// events' epoch and sequence number. It is written as the Python library writes it, whose files a store reads.
type eventToken struct {
	E string `json:"e"`           // the journal's epoch
	N int64  `json:"n"`           // its position
	V any    `json:"v,omitempty"` // the events' epoch and the last event, [epoch, seq]
}

// last is the event a token names; false for a token given without one.
func (t eventToken) last() (epoch string, seq int64, ok bool) {
	pair, _ := t.V.([]any)
	if len(pair) != 2 {
		return "", 0, false
	}
	epoch, named := pair[0].(string)
	number, _ := pair[1].(json.Number)
	seq, err := number.Int64()
	return epoch, seq, named && err == nil
}

// journalPoint is the journal's epoch and position now; "" and 0 for a library without one.
func (s *Server) journalPoint() (string, int64) {
	if j := s.journal(); j != nil {
		return j.Epoch(), j.Position()
	}
	return "", 0
}

func (s *Server) eventID(epoch string, position, seq int64) string {
	return s.cursors.sealer.seal("s", eventToken{E: epoch, N: position, V: []any{s.events.store.Epoch(), seq}})
}

// emit keeps an event of the server's own (a request done, a backup kept: SPEC.md § 18.2) for the streams that may
// see it. It does nothing without events.
func (s *Server) emit(event string, data map[string]any, user, platform, titleID string) {
	if s.events == nil {
		return
	}
	defer s.underway.begin().end()
	if user != "" {
		if there, err := s.remains(context.Background(), user); err != nil || !there {
			if err != nil {
				s.failed(nil, err)
			}
			return
		}
	}
	epoch, position := s.journalPoint()
	s.emitAt(epoch, position, StoredEvent{Event: event, Data: data, Scope: eventScopes[event], User: user, Platform: platform, TitleID: titleID})
}

func (s *Server) emitAt(epoch string, position int64, e StoredEvent) {
	s.events.emit(e, func(seq int64) string { return s.eventID(epoch, position, seq) })
}

// LibraryChanged tells the server that the library changed, for the event `library` (SPEC.md § 18.2), each caller
// being told only of the families and platforms of which it sees a change. A MemoryLibrary does it by itself; call it
// from a library that does not implement ChangeSource.
func (s *Server) LibraryChanged(changes ...LibraryChange) {
	if s.events == nil || len(changes) == 0 {
		return
	}
	epoch, position := s.journalPoint()
	s.libraryChangedAt(epoch, position, changes)
}

func (s *Server) libraryChangedAt(epoch string, position int64, changes []LibraryChange) {
	s.emitAt(epoch, position, StoredEvent{Event: "library", Data: map[string]any{"schema": lantern.Schema}, Scope: "library", Changes: changes})
}

// Shutdown tells every stream that the server stops (`shutdown`, L-18.2-2), and ends them: call it before the
// application stops on purpose (http.Server.RegisterOnShutdown(s.Shutdown)). A stream opened after it ends at
// once.
func (s *Server) Shutdown() {
	if s.events != nil {
		s.events.stop()
	}
}

// wakeStreams makes the streams look again at their token: one revoked, an account frozen or deleted ends its streams
// (L-18.1-8).
func (s *Server) wakeStreams() {
	if s.events != nil {
		s.events.wake()
	}
}

// canSee is an event's data for this caller, or false when it may not see it (SPEC.md § 18.2): of its scopes and its
// account, of its platform when it named one, within its rating cap. hide tells what its cap hides.
func canSee(c *caller, platform string, hide func(platform, titleID string) bool, rec *StoredEvent) (map[string]any, bool) {
	if rec.Event == "ready" || rec.Event == "shutdown" || rec.Event == "maintenance" {
		return rec.Data, true
	}
	admin := slices.Contains(c.scopes, "admin")
	if rec.Event == "message" {
		return seenMessage(c, admin, rec)
	}
	adminSees := rec.Event == "request" && admin // every account's requests (SPEC.md § 11, L-11-6)
	if rec.Scope == "" || (!slices.Contains(c.scopes, rec.Scope) && !adminSees) {
		return nil, false
	}
	if rec.Event == "library" {
		families, platforms := map[string]bool{}, map[string]bool{}
		for _, ch := range rec.Changes {
			if platform != "" && ch.Platform != platform {
				continue
			}
			hidden := false
			if c.cap != nil {
				if ch.Ratings != nil {
					hidden = lantern.HiddenByCap(ch.Ratings, c.cap)
				} else if ch.TitleID != "" {
					hidden = hide(ch.Platform, ch.TitleID)
				}
			}
			if !hidden {
				families[ch.Family], platforms[ch.Platform] = true, true
			}
		}
		if len(families) == 0 {
			return nil, false
		}
		return map[string]any{"schema": lantern.Schema, "families": sortedKeys(families), "platforms": sortedKeys(platforms)}, true
	}
	if rec.User != "" && rec.User != c.name && !adminSees {
		return nil, false
	}
	if platform != "" && rec.Platform != "" && rec.Platform != platform {
		return nil, false
	}
	if c.cap != nil && rec.TitleID != "" && rec.Platform != "" && hide(rec.Platform, rec.TitleID) {
		return nil, false
	}
	if adminSees && rec.User != "" { // an administrator is told whose request it is
		out := make(map[string]any, len(rec.Data)+1)
		for k, v := range rec.Data {
			out[k] = v
		}
		out["user"] = rec.User
		return out, true
	}
	return rec.Data, true
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// eventStart is the sequence number a stream or a long poll starts after: the token's, or now's without one.
// A token the server never gave is a 400, one too old (another process, a start before, events dropped) a 410
// (L-18.1-4).
//
// It also gives the id to answer `ready` with: one made again from what the token holds, never the text the client sent.
func (s *Server) eventStart(r *http.Request, since string) (int64, string, *Problem) {
	seq, floor, err := s.events.state(r.Context())
	if err != nil {
		return 0, "", s.fail(r, err)
	}
	if since == "" {
		epoch, position := s.journalPoint()
		return seq, s.eventID(epoch, position, seq), nil
	}
	raw, err := s.cursors.sealer.open("s", since)
	if err != nil {
		return 0, "", badRequest("Unknown event id: one this server never gave.")
	}
	var tok eventToken
	numbers := json.NewDecoder(bytes.NewReader(raw))
	numbers.UseNumber()
	if err := numbers.Decode(&tok); err != nil {
		return 0, "", badRequest("Unknown event id.")
	}
	epoch, last, ok := tok.last()
	if !ok || epoch != s.events.store.Epoch() || last < floor {
		return 0, "", eventsGone()
	}
	if last > seq {
		return 0, "", badRequest("Unknown event id: one this server never gave.")
	}
	return last, s.eventID(tok.E, tok.N, last), nil
}

// sees is canSee, a turn being told to its own device alone.
func (s *Server) sees(r *http.Request, c *caller, platform string, hide func(platform, titleID string) bool, rec *StoredEvent) (map[string]any, bool) {
	if rec.Event != "turn" {
		return canSee(c, platform, hide, rec)
	}
	if !slices.Contains(c.scopes, rec.Scope) {
		return nil, false
	}
	return turnFor(s.lineCaller(r, c).Key, rec)
}

// hideFor is what the caller's rating cap hides, read when an event needs it.
func (s *Server) hideFor(r *http.Request, c *caller) func(platform, titleID string) bool {
	var hide func(string, string) bool
	return func(platform, titleID string) bool {
		if hide == nil {
			h, err := s.hider(r, c)
			if err != nil { // what is not known to be shown is hidden
				return true
			}
			hide = h
		}
		return hide(platform, titleID)
	}
}

// streamKey is what a stream's slot is counted against: the token, or an anonymous caller's address.
func (s *Server) streamKey(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("Authorization")); h != "" {
		// The token alone: `Bearer T`, `bearer T` and `Bearer  T` are one caller (the authentication reads
		// them alike), so they share their slots.
		if _, token, ok := strings.Cut(h, " "); ok {
			h = strings.TrimSpace(token)
		}
		sum := sha256.Sum256([]byte(h))
		return "t:" + hex.EncodeToString(sum[:])
	}
	return "a:" + s.clientAddr(r)
}

// sseEvent is an event as the stream writes it: its id, type, and its data on one line of JSON.
func sseEvent(id, event string, data map[string]any) []byte {
	line, _ := json.Marshal(data)
	var b strings.Builder
	if id != "" {
		b.WriteString("id: " + id + "\n")
	}
	b.WriteString("event: " + event + "\ndata: " + string(line) + "\n\n")
	return []byte(b.String())
}

// handleEvents is GET <base>/v1/events (SPEC.md § 18.1): a stream of Server-Sent Events.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) *Problem {
	endWork(r)
	q, p := query(r)
	if p != nil {
		return p
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	since := q["since"]
	if since == "" {
		since = strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	}
	last, lastID, p := s.eventStart(r, since)
	if p != nil {
		return p
	}
	flusher := http.NewResponseController(w)
	key := s.streamKey(r)
	h := s.events
	if !h.take(key) {
		return slowDown(time.Duration(h.opts.Heartbeat)*time.Second, fmt.Sprintf("At most %d event streams at once (SPEC.md § 18.4).", h.opts.Streams))
	}
	defer h.release(key)
	c := callerOf(r)
	hide := s.hideFor(r, c)

	head := w.Header()
	head.Set("Content-Type", "text/event-stream")
	head.Set("Cache-Control", "no-store")
	head.Set("X-Accel-Buffering", "no")
	head.Set("Connection", "close") // the end of a stream is the end of its connection
	head.Set("Vary", "Authorization, Lantern-Platform")
	_ = flusher.SetWriteDeadline(time.Time{}) // a server's write timeout is for answers, not for a stream
	w.WriteHeader(http.StatusOK)
	write := func(b []byte) bool {
		if _, err := w.Write(b); err != nil {
			return false
		}
		return flusher.Flush() == nil
	}
	if !write(append([]byte("retry: "+strconv.Itoa(h.opts.Retry*1000)+"\n\n"), sseEvent(lastID, "ready", map[string]any{"schema": lantern.Schema})...)) {
		return nil
	}
	// Heartbeat is the longest silence promised (L-18.1-6): the line leaves a fifth sooner, which leaves a slow machine
	// and the network the time to carry it
	beat := time.Duration(h.opts.Heartbeat) * time.Second * 4 / 5
	timer := time.NewTimer(beat)
	defer timer.Stop()
	ends := time.NewTimer(h.opts.Lifetime)
	defer ends.Stop()
	alive := func() bool {
		now, p := s.account(r)
		// a maintenance that keeps the accounts from being read refuses nobody
		return p == nil && now.state != "frozen" || p != nil && p.Maintenance != nil
	}
	for {
		woken := h.wait() // before the events are read, so that none falls between
		select {
		case <-h.stopping:
			// the last event read here: one that came since is sent after the restart
			write(sseEvent(lastID, "shutdown", map[string]any{"schema": lantern.Schema, "retry": h.opts.Retry}))
			return nil
		default:
		}
		if !alive() {
			return nil
		}
		over := s.closes(c, "events") // asked first: what announces it is then told, and is among the events read next
		s.maintenance.Follow()
		var out []byte
		kept, err := h.after(r.Context(), last)
		if err != nil {
			if r.Context().Err() == nil {
				s.fail(r, err) // the client connects again, and is answered then
			}
			return nil
		}
		for _, e := range kept {
			last, lastID = e.Seq, e.ID
			if data, ok := s.sees(r, c, platform, hide, &e); ok {
				out = append(out, sseEvent(e.ID, e.Event, data)...)
			}
		}
		if len(out) > 0 {
			if !write(out) {
				return nil
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(beat)
		}
		if over {
			return nil
		}
		select {
		case <-r.Context().Done():
			return nil
		case <-h.stopping:
		case <-woken:
		case <-ends.C:
			return nil
		case <-timer.C:
			if !alive() || !write([]byte(": heartbeat\n\n")) {
				return nil
			}
			timer.Reset(beat)
		}
	}
}

// handleLongPoll is GET <base>/v1/changes?since=&wait= (SPEC.md § 18.3): the changes, and the events after since that
// the stream would send this caller, once there is one or `wait` seconds have passed.
func (s *Server) handleLongPoll(w http.ResponseWriter, r *http.Request) *Problem {
	endWork(r)
	q, p := query(r)
	if p != nil {
		return p
	}
	wait, since := q["wait"], q["since"]
	seconds, err := strconv.Atoi(wait)
	if err != nil || seconds < 0 || since == "" || strings.TrimLeft(wait, "0123456789") != "" {
		return badRequest("wait is a number of seconds, from 0, with since (SPEC.md § 18.3).")
	}
	platform, p := platformOf(r, q, false)
	if p != nil {
		return p
	}
	start, _, p := s.eventStart(r, since)
	if p != nil {
		return p
	}
	h := s.events
	// A waiting poll holds a slot like a stream does, as many as a stream's (SPEC.md § 18.4), counted apart.
	key := "p:" + s.streamKey(r)
	if !h.take(key) {
		return slowDown(time.Duration(h.opts.Heartbeat)*time.Second, fmt.Sprintf("At most %d event streams at once (SPEC.md § 18.4).", h.opts.Streams))
	}
	defer h.release(key)
	c := callerOf(r)
	hide := s.hideFor(r, c)
	deadline := time.NewTimer(time.Duration(min(seconds, h.opts.Wait)) * time.Second)
	defer deadline.Stop()
	var found []map[string]any
	var examined int64
	for {
		woken := h.wait()
		if examined, _, err = h.state(r.Context()); err != nil {
			return s.fail(r, err)
		}
		kept, err := h.after(r.Context(), start)
		if err != nil {
			return s.fail(r, err)
		}
		for _, e := range kept {
			if e.Seq > examined {
				break
			}
			if e.Event == "ready" || e.Event == "shutdown" {
				continue
			}
			if data, ok := s.sees(r, c, platform, hide, &e); ok {
				found = append(found, map[string]any{"id": e.ID, "event": e.Event, "data": data})
			}
		}
		if len(found) > 0 {
			break
		}
		start = examined
		stop := false
		select {
		case <-woken:
		case <-deadline.C:
			stop = true
		case <-h.stopping:
			stop = true
		case <-r.Context().Done():
			return nil
		}
		if stop {
			break
		}
		// The token may be revoked since, its account frozen, or deleted and made again.
		if c, p = s.account(r); p == nil {
			p = s.allow(c, "events")
		}
		if p != nil {
			return p
		}
		hide = s.hideFor(r, c)
	}
	epoch, position := s.journalPoint()
	added, removed := []lantern.App{}, []string{}
	if j := s.journal(); j != nil && s.allow(c, "changes") == nil {
		after, p := s.sincePosition("s", since, j)
		if p != nil {
			return p
		}
		apps, gone, err := j.AppChanges(r.Context(), after, platform)
		if err != nil {
			return s.fail(r, err)
		}
		hideApp, err := s.hider(r, c)
		if err != nil {
			return s.fail(r, err)
		}
		for _, a := range apps {
			if a.Platform == "web" {
				continue
			}
			if !strings.Contains(a.File, "/") {
				a.File = FilePath(s.base, a.File)
			}
			if !hideApp(a.Platform, a.TitleID) {
				added = append(added, a)
			}
		}
		if gone != nil {
			removed = gone
		}
	}
	events := make([]map[string]any, len(found))
	copy(events, found)
	w.Header().Set("Cache-Control", "no-store")
	s.writeJSON(w, r, http.StatusOK, map[string]any{
		"schema": lantern.Schema, "added": added, "removed": removed, "since": s.eventID(epoch, position, examined), "events": events,
	})
	return nil
}
