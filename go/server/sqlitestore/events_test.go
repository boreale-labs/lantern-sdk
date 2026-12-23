// SPDX-License-Identifier: MIT

package sqlitestore_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

func openEvents(t *testing.T, path string) *sqlitestore.Events {
	t.Helper()
	store, err := sqlitestore.OpenEvents(path)
	return opened(t, store, err)
}

func openJournal(t *testing.T, path string, keep int) *sqlitestore.Journal {
	t.Helper()
	log, err := sqlitestore.OpenJournal(path, keep)
	return opened(t, log, err)
}

func TestTheContractsOfWhatHappened(t *testing.T) {
	storetest.Events(t, openEvents(t, filepath.Join(t.TempDir(), "events")))
	storetest.ChangeLog(t, openJournal(t, filepath.Join(t.TempDir(), "journal"), 3))
	if _, err := sqlitestore.OpenJournal(filepath.Join(t.TempDir(), "journal"), -1); err == nil {
		t.Error("a journal of less than nothing")
	}
}

// eventToken is an event's id as either library seals it, with the secret of testdata/events.py.
func eventToken(epoch string, seq int64) string {
	raw := fmt.Appendf(nil, `{"e":"","n":0,"v":[%q,%d]}`, epoch, seq)
	mac := hmac.New(sha256.New, []byte(strings.Repeat("s", 32)))
	mac.Write(append([]byte("s."), raw...))
	return "s_" + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:16])
}

// What testdata/events.py writes: four events, of which the last three are kept.
var happened = []server.StoredEvent{
	{Seq: 1, Event: "sync", Data: map[string]any{"schema": json.Number("1"), "collection": "wishes", "rev": json.Number("1")}, Scope: "sync.read", User: "lea"},
	{Seq: 2, Event: "request", Data: map[string]any{"schema": json.Number("1"), "platform": "switch", "title_id": "0100000000000001", "status": "Été"},
		Scope: "requests", User: "lea", Platform: "switch", TitleID: "0100000000000001"},
	{Seq: 3, Event: "message", Data: map[string]any{"schema": json.Number("1"), "id": "m_1", "from": "server",
		"unread": map[string]any{"lea": json.Number("2")}}, Scope: "messages"},
	{Seq: 4, Event: "library", Data: map[string]any{"schema": json.Number("1")}, Scope: "library", Changes: []server.LibraryChange{
		{Family: "titles", Platform: "switch", TitleID: "0100000000000001"},
		{Family: "homebrew", Platform: "ps5", Ratings: []lantern.Rating{{System: "PEGI", Rating: "7",
			Extra: map[string]json.RawMessage{"region": json.RawMessage(`"EU"`)}}}}}},
}

func fillEvents(t *testing.T, path string) {
	t.Helper()
	store := openEvents(t, path)
	for _, e := range happened {
		if err := store.Add(ctx, e, 3, func(seq int64) string { return eventToken(store.Epoch(), seq) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkEvents(t *testing.T, path string) {
	t.Helper()
	store := openEvents(t, path)
	if last, floor, err := store.State(ctx); err != nil || last != 4 || floor != 1 {
		t.Errorf("it stands at %d, %d (%v)", last, floor, err)
	}
	want := slices.Clone(happened[1:])
	for i := range want {
		want[i].ID = eventToken(store.Epoch(), want[i].Seq)
	}
	if got, err := store.After(ctx, 1); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v %v, not %+v", got, err, want)
	}
	if err := store.Add(ctx, server.StoredEvent{Event: "sync"}, 3, func(seq int64) string { return fmt.Sprint(seq) }); err != nil {
		t.Error(err)
	}
	if got, err := store.After(ctx, 4); err != nil || len(got) != 1 || got[0].ID != "5" {
		t.Errorf("the next one: %+v %v", got, err)
	}
}

// What write_journal of typescript/test/fixtures/sqlite_cross.py records.
var recorded = []server.Change{
	{Kind: "added", Key: "a1", Platform: "switch"}, {Kind: "title", Key: "switch/0100", Platform: "switch"}, {Kind: "added", Key: "a2", Platform: "ps5"},
}

func fillJournal(t *testing.T, path string) {
	t.Helper()
	log := openJournal(t, path, 0)
	for _, c := range recorded {
		if _, err := log.Record(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkJournal(t *testing.T, path string) {
	t.Helper()
	log := openJournal(t, path, 2)
	kinds := []string{"added", "title"}
	if got, err := log.Since(ctx, 0, kinds, ""); err != nil || !slices.Equal(got, recorded) {
		t.Errorf("%+v %v", got, err)
	}
	if at, err := log.Record(ctx, server.Change{Kind: "removed", Key: "a1", Platform: "switch"}); err != nil || at != 4 {
		t.Error("the next one:", at, err)
	}
	if last, floor, err := log.State(ctx); err != nil || last != 4 || floor != 2 {
		t.Errorf("it stands at %d, %d (%v)", last, floor, err)
	}
}

func TestWhatHappenedSurvivesARestart(t *testing.T) {
	folder := t.TempDir()
	events, journal := filepath.Join(folder, "events"), filepath.Join(folder, "journal")
	fillEvents(t, events)
	epoch := openEvents(t, events).Epoch()
	checkEvents(t, events)
	fillJournal(t, journal)
	named := openJournal(t, journal, 0).Epoch()
	checkJournal(t, journal)
	if openEvents(t, events).Epoch() != epoch || openJournal(t, journal, 0).Epoch() != named || epoch == named {
		t.Error("a file keeps its epoch, its own")
	}
}

// Two openings of one file, as two processes have, number the events together.
func TestEventsOfSeveralOpenings(t *testing.T) {
	const openings, each = 4, 20
	path := filepath.Join(t.TempDir(), "events")
	var wg sync.WaitGroup
	for range openings {
		store := openEvents(t, path)
		wg.Go(func() {
			for range each {
				if err := store.Add(ctx, server.StoredEvent{Event: "sync"}, 1000, func(seq int64) string { return fmt.Sprint(seq) }); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	kept, err := openEvents(t, path).After(ctx, 0)
	if err != nil || len(kept) != openings*each {
		t.Fatalf("%d events %v", len(kept), err)
	}
	for i, e := range kept {
		if e.Seq != int64(i+1) || e.ID != fmt.Sprint(i+1) {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
}

func TestEventsThatAreDamaged(t *testing.T) {
	for column, value := range map[string]string{"data": "{", "changes": "nothing"} {
		path := filepath.Join(t.TempDir(), "events")
		fillEvents(t, path)
		if _, err := raw(t, path).Exec("UPDATE events SET "+column+" = ?", value); err != nil {
			t.Fatal(err)
		}
		if got, err := openEvents(t, path).After(ctx, 1); err == nil || !strings.Contains(err.Error(), "event 2") {
			t.Errorf("%s: %+v %v", column, got, err)
		}
	}
}

// What is told of a deleted account leaves the file: its pages and its log. L-5.7-7
func TestEventsErasedLeaveTheFile(t *testing.T) {
	folder := t.TempDir()
	store := openEvents(t, filepath.Join(folder, "events"))
	held := func() (found bool) {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(folder, "*"))
		if err != nil || len(files) == 0 {
			t.Fatal(files, err)
		}
		for _, path := range files {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			found = found || strings.Contains(string(raw), "marguerite")
		}
		return found
	}
	for _, e := range []server.StoredEvent{
		{Event: "save", Data: map[string]any{"schema": 1}, User: "marguerite"},
		{Event: "message", Data: map[string]any{"unread": map[string]int64{"marguerite": 1, "noa": 1}}},
	} {
		if err := store.Add(ctx, e, 10, func(seq int64) string { return fmt.Sprint(seq) }); err != nil {
			t.Fatal(err)
		}
	}
	if !held() {
		t.Fatal("not kept")
	}
	if err := store.Forget(ctx, "marguerite"); err != nil || held() {
		t.Error("what tells of the account is still in the file", err)
	}
}
