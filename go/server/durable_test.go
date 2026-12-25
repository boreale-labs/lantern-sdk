// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// The events and the journal of a server whose stores outlive it, and what it does when one of them fails.

func TestWhatHappenedInMemory(t *testing.T) {
	storetest.Events(t, server.NewMemoryEvents())
	storetest.ChangeLog(t, server.NewMemoryJournal(3))
}

func openEvents(t *testing.T, path string) *sqlitestore.Events {
	t.Helper()
	store, err := sqlitestore.OpenEvents(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func openJournal(t *testing.T, path string) *sqlitestore.Journal {
	t.Helper()
	log, err := sqlitestore.OpenJournal(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	return log
}

var sealing = []byte(strings.Repeat("s", 32))

func sharing(store server.EventStore) server.Options {
	return server.Options{Secret: sealing, Events: &server.EventOptions{Heartbeat: 5, Wait: 30, Store: store, Poll: 20 * time.Millisecond}}
}

func (w *watch) ask(titleID string) {
	w.t.Helper()
	w.json("et_sam", "POST", "/requests", map[string]any{"schema": 1, "title_id": titleID})
}

// L-18.1-3, L-18.2-2
func TestEventsResumeAfterARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	before := newWatch(t, sharing(openEvents(t, path)))
	s, start := before.ready("et_sam", "/events")
	before.ask("0100ABCD00010000")
	first := s.until("request")
	before.s.Shutdown()
	end := s.until("shutdown")
	before.ask("0100ABCD00020000") // which the stream did not live to send

	after := newWatch(t, sharing(openEvents(t, path)))
	for since, want := range map[string][]string{
		start: {"0100ABCD00010000", "0100ABCD00020000"}, first.id: {"0100ABCD00020000"}, end.id: {"0100ABCD00020000"},
	} {
		again, id := after.ready("et_sam", "/events", "Last-Event-ID", since)
		if id != since {
			t.Errorf("ready's id %s, not %s", id, since)
		}
		for _, titleID := range want {
			if got := again.until("request"); !strings.Contains(got.data, titleID) {
				t.Errorf("%+v, not %s", got, titleID)
			}
		}
		again.res.Body.Close()
	}
	// without the file, or the secret, the id is of no use
	other := sharing(nil)
	if _, res := newWatch(t, other).open("et_sam", "/events", "Last-Event-ID", start); res.StatusCode != 410 {
		t.Errorf("events that a restart lost: %d", res.StatusCode)
	}
	other = sharing(openEvents(t, path))
	other.Secret = nil
	if _, res := newWatch(t, other).open("et_sam", "/events", "Last-Event-ID", start); res.StatusCode != 400 {
		t.Errorf("another secret: %d", res.StatusCode)
	}
}

// Two servers on one file, as two processes are: an event of one wakes the streams and the long polls of the other.
func TestEventsReachTheOtherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	one, other := newWatch(t, sharing(openEvents(t, path))), newWatch(t, sharing(openEvents(t, path)))
	s, start := other.ready("et_sam", "/events")
	polled := make(chan response, 1)
	go func() {
		polled <- other.as("et_sam", "GET", "/changes?wait=20&since="+url.QueryEscape(start), nil)
	}()
	time.Sleep(100 * time.Millisecond)
	one.ask("0100ABCD00010000")
	if got := s.until("request"); !strings.Contains(got.data, "0100ABCD00010000") {
		t.Errorf("%+v", got)
	}
	select {
	case r := <-polled:
		if !strings.Contains(string(r.body), "0100ABCD00010000") {
			t.Errorf("%s", r.body)
		}
	case <-time.After(3 * time.Second):
		t.Error("the long poll did not end with the event")
	}
	// once nothing waits the file is left alone, and is looked at again for the next stream
	s.res.Body.Close()
	time.Sleep(100 * time.Millisecond)
	s, _ = other.ready("et_sam", "/events")
	one.ask("0100ABCD00020000")
	if got := s.until("request"); !strings.Contains(got.data, "0100ABCD00020000") {
		t.Errorf("%+v", got)
	}
}

func shelfOf(t *testing.T, log server.ChangeLog, ids ...string) *server.MemoryLibrary {
	t.Helper()
	lib := server.NewMemoryLibrary("/api/lantern", server.WithChangeLog(log))
	for _, id := range ids {
		addGame(t, lib, id)
	}
	return lib
}

func addGame(t *testing.T, lib *server.MemoryLibrary, id string) {
	t.Helper()
	if _, err := lib.AddAppBytes(lantern.App{ID: id, Platform: "switch", TitleID: lumen, AppID: lumen, Type: "base", Format: "nsp"}, []byte(id)); err != nil {
		t.Fatal(err)
	}
}

func namesOf(apps []lantern.App) (ids []string) {
	for _, a := range apps {
		ids = append(ids, a.ID)
	}
	slices.Sort(ids)
	return ids
}

// L-6.4-2
func TestChangesAfterARestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	lib := shelfOf(t, openJournal(t, path), "a_one", "a_two")
	f := newFixtureOver(t, lib, server.Options{Secret: sealing})
	var changes lantern.Changes
	f.get("/changes").json(t, &changes)
	since := changes.Since
	lib.RemoveApp("a_one")

	lib = shelfOf(t, openJournal(t, path), "a_two", "a_three")
	f = newFixtureOver(t, lib, server.Options{Secret: sealing})
	f.get("/changes?since="+since).json(t, &changes)
	if got := namesOf(changes.Added); !slices.Equal(got, []string{"a_three", "a_two"}) || !slices.Equal(changes.Removed, []string{"a_one"}) {
		t.Errorf("added %v, removed %v", got, changes.Removed)
	}
	// a journal in memory starts over
	newFixtureOver(t, shelfOf(t, server.NewMemoryJournal(0)), server.Options{Secret: sealing}).get("/changes?since="+since).problem(t, 410, "gone")
}

// outage is the error a store or a log gives while it lasts.
type outage struct {
	mu  sync.Mutex
	err error
}

func (o *outage) set(err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.err = err
}

func (o *outage) now() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.err
}

type failingEvents struct {
	*server.MemoryEvents
	outage outage
}

func (f *failingEvents) Add(ctx context.Context, e server.StoredEvent, keep int, id func(int64) string) error {
	if err := f.outage.now(); err != nil {
		return err
	}
	return f.MemoryEvents.Add(ctx, e, keep, id)
}

type failingLog struct {
	*server.MemoryJournal
	outage outage
}

func (f *failingLog) Record(ctx context.Context, c server.Change) (int64, error) {
	if err := f.outage.now(); err != nil {
		return 0, err
	}
	return f.MemoryJournal.Record(ctx, c)
}

// An event that the store refuses is not lost: reading fails until it is kept, and it is then sent.
func TestAnEventThatTheStoreRefuses(t *testing.T) {
	store := &failingEvents{MemoryEvents: server.NewMemoryEvents()}
	opts := sharing(store)
	full := errors.New("the disk is full")
	var mu sync.Mutex
	var told []error
	opts.OnError = func(_ *http.Request, err error) {
		mu.Lock()
		defer mu.Unlock()
		told = append(told, err)
	}
	w := newWatch(t, opts)
	s, start := w.ready("et_sam", "/events")
	store.outage.set(full)
	w.ask("0100ABCD00010000") // the request itself is kept, and answered
	if b, ok := s.next(3 * time.Second); ok {
		t.Errorf("the stream goes on: %+v", b)
	}
	if _, res := w.open("et_sam", "/events", "Last-Event-ID", start); res.StatusCode != 500 {
		t.Errorf("a stream: %d", res.StatusCode)
	}
	if r := w.as("et_sam", "GET", "/changes", nil); r.StatusCode != 500 {
		t.Errorf("the changes: %d", r.StatusCode)
	}
	mu.Lock()
	if len(told) != 3 || !errors.Is(told[0], full) {
		t.Errorf("OnError was told %v", told)
	}
	mu.Unlock()
	store.outage.set(nil)
	w.ask("0100ABCD00020000")
	again, _ := w.ready("et_sam", "/events", "Last-Event-ID", start)
	for _, id := range []string{"0100ABCD00010000", "0100ABCD00020000"} {
		if got := again.until("request"); !strings.Contains(got.data, id) {
			t.Errorf("%+v, not %s", got, id)
		}
	}
}

// Nor is a change that the journal refuses.
func TestAChangeThatTheJournalRefuses(t *testing.T) {
	log := &failingLog{MemoryJournal: server.NewMemoryJournal(0)}
	lib := shelfOf(t, log, "a_one")
	f := newFixtureOver(t, lib, server.Options{})
	var changes lantern.Changes
	f.get("/changes").json(t, &changes)
	since := changes.Since
	log.outage.set(errors.New("the disk is full"))
	addGame(t, lib, "a_two")
	lib.RemoveApp("a_one")
	f.get("/changes?since="+since).problem(t, 500, "internal")
	log.outage.set(nil)
	f.get("/changes?since="+since).json(t, &changes)
	if got := namesOf(changes.Added); !slices.Equal(got, []string{"a_two"}) || !slices.Equal(changes.Removed, []string{"a_one"}) {
		t.Errorf("added %v, removed %v", got, changes.Removed)
	}
}

func eachStore(t *testing.T, test func(t *testing.T, store server.EventStore)) {
	t.Run("in memory", func(t *testing.T) { test(t, nil) })
	t.Run("in a file", func(t *testing.T) { test(t, openEvents(t, filepath.Join(t.TempDir(), "events"))) })
}

// told are the events of a long poll that waits for nothing, as `<event> <data>`.
func (d *desk) told(token, since string) (events []string) {
	d.t.Helper()
	r := d.as(token, "GET", "/changes?wait=0&since="+url.QueryEscape(since), nil)
	if r.StatusCode != 200 {
		d.t.Fatalf("%s: %d %s", token, r.StatusCode, r.body)
	}
	var doc struct {
		Events []struct {
			Event string
			Data  json.RawMessage
		}
	}
	r.json(d.t, &doc)
	for _, e := range doc.Events {
		events = append(events, e.Event+" "+string(e.Data))
	}
	return events
}

// again deletes lea's account, and makes it and its device again.
func (d *desk) again() {
	d.t.Helper()
	if r := d.as("et_ada", "DELETE", "/admin/users/lea?confirm=lea", nil); r.StatusCode != 204 {
		d.t.Fatalf("%d %s", r.StatusCode, r.body)
	}
	if err := d.accounts.CreateUser(d.t.Context(), server.User{Name: "lea", Scopes: everyday}); err != nil {
		d.t.Fatal(err)
	}
	d.pair("et_lea2", "lea", everyday, server.IssueOptions{})
}

// L-5.7-7
func TestAnAccountMadeAgainInheritsNoEvent(t *testing.T) {
	eachStore(t, func(t *testing.T, store server.EventStore) {
		d := newDesk(t, sharing(store))
		var changes lantern.Changes
		d.as("et_lea", "GET", "/changes", nil).json(t, &changes)
		since := changes.Since
		d.post("et_lea", saveTitle, zipOf(t, 50))
		d.json("et_lea", "POST", "/requests", map[string]any{"schema": 1, "platform": "switch", "title_id": nowhere})
		d.message(d.write("et_lea", "Hello", nil), 201)
		d.message(d.answer("Hello all", map[string]any{"everyone": true}), 201)
		if got := d.told("et_lea", since); len(got) != 4 {
			t.Fatalf("before: %v", got)
		}
		noa := d.told("et_noa", since)

		d.again()
		if got := d.told("et_lea2", since); len(got) != 0 {
			t.Errorf("the new account reads the former one's: %v", got)
		}
		for _, e := range d.told("et_ada", since) {
			if strings.Contains(e, "lea") {
				t.Errorf("an administrator still reads %s", e)
			}
		}
		if got := d.told("et_noa", since); len(got) != 1 || !slices.Equal(got, noa) || !strings.Contains(got[0], `"unread":1`) {
			t.Errorf("another account: %v, not %v", got, noa)
		}
		d.message(d.write("et_lea2", "Hello again", nil), 201)
		if got := d.told("et_lea2", since); len(got) != 1 || !strings.HasPrefix(got[0], "message ") {
			t.Errorf("its own: %v", got)
		}
	})
}

// L-5.7-7: a long poll that a deleted account's device left waiting is not given what the next account does.
func TestALongPollLooksAtItsTokenAgain(t *testing.T) {
	eachStore(t, func(t *testing.T, store server.EventStore) {
		d := newDesk(t, sharing(store))
		var changes lantern.Changes
		d.as("et_lea", "GET", "/changes", nil).json(t, &changes)
		waiting := func(token string) <-chan response {
			polled := make(chan response, 1)
			go func() { polled <- d.as(token, "GET", "/changes?wait=20&since="+url.QueryEscape(changes.Since), nil) }()
			time.Sleep(200 * time.Millisecond)
			return polled
		}
		ends := func(polled <-chan response, status int, code string) {
			t.Helper()
			select {
			case r := <-polled:
				r.problem(t, status, code)
			case <-time.After(3 * time.Second):
				t.Error("it still waits")
			}
		}
		polled := waiting("et_lea")
		d.again()
		ends(polled, 401, "unauthorized")
		polled = waiting("et_noa")
		d.json("et_ada", "PATCH", "/admin/users/noa", map[string]any{"schema": 1, "state": "frozen"})
		ends(polled, 403, "account_frozen")
	})
}

// What waits for a store that fails is erased with the account too.
func TestAnEventThatWaitsIsErasedWithItsAccount(t *testing.T) {
	store := &failingEvents{MemoryEvents: server.NewMemoryEvents()}
	d := newDesk(t, sharing(store))
	var changes lantern.Changes
	d.as("et_lea", "GET", "/changes", nil).json(t, &changes)
	store.outage.set(errors.New("the disk is full"))
	d.message(d.write("et_lea", "Hello", nil), 201)
	d.message(d.answer("Hello all", map[string]any{"everyone": true}), 201)
	d.again()
	store.outage.set(nil)
	if got := d.told("et_lea2", changes.Since); len(got) != 0 {
		t.Errorf("%v", got)
	}
	if got := d.told("et_noa", changes.Since); len(got) != 1 {
		t.Errorf("another account: %v", got)
	}
}
