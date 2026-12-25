// SPDX-License-Identifier: MIT

package storetest

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

func isGone(err error) bool {
	var p *server.Problem
	return errors.As(err, &p) && p.Status == 410
}

// Events is what an EventStore does, whatever keeps it; store is empty.
func Events(t *testing.T, store server.EventStore) {
	t.Helper()
	ctx := t.Context()
	epoch := store.Epoch()
	stands := func(seq, floor int64) {
		t.Helper()
		if last, gone, err := store.State(ctx); err != nil || last != seq || gone != floor {
			t.Errorf("it stands at %d, %d (%v), not %d, %d", last, gone, err, seq, floor)
		}
	}
	stands(0, 0)
	if none, err := store.After(ctx, 0); err != nil || len(none) != 0 {
		t.Errorf("before the first: %+v %v", none, err)
	}
	id := func(seq int64) string { return fmt.Sprintf("s_%d", seq) }
	asked := server.StoredEvent{Event: "request", Data: map[string]any{"status": "Été <open>"}, Scope: "requests", User: "lea",
		Platform: "switch", TitleID: "0100000000000001"}
	changed := server.StoredEvent{Event: "library", Data: map[string]any{}, Scope: "library", Changes: []server.LibraryChange{
		{Family: "titles", Platform: "switch", TitleID: "0100000000000001"},
		{Family: "homebrew", Platform: "ps5", Ratings: []lantern.Rating{{System: "PEGI", Rating: "7",
			Extra: map[string]json.RawMessage{"region": json.RawMessage(`"EU"`)}}, {System: "ESRB", Rating: "E"}}},
		{Family: "homebrew", Platform: "linux", Ratings: []lantern.Rating{}}, // which none rates, unlike one not read
	}}
	for _, e := range []server.StoredEvent{asked, changed, {Event: "sync"}} {
		if err := store.Add(ctx, e, 3, id); err != nil {
			t.Fatal(err)
		}
	}
	stands(3, 0)
	asked.Seq, asked.ID, changed.Seq, changed.ID = 1, "s_1", 2, "s_2"
	if got := must[[]server.StoredEvent](t)(store.After(ctx, 0)); len(got) != 3 || !reflect.DeepEqual(got[:2], []server.StoredEvent{asked, changed}) ||
		got[2].Seq != 3 || got[2].ID != "s_3" || got[2].Scope != "" || got[2].User != "" {
		t.Errorf("%+v", got)
	}
	// the oldest go, and are not left out unsaid
	for range 2 {
		if err := store.Add(ctx, server.StoredEvent{Event: "sync"}, 3, id); err != nil {
			t.Fatal(err)
		}
	}
	stands(5, 2)
	if got := must[[]server.StoredEvent](t)(store.After(ctx, 2)); len(got) != 3 || got[0].Seq != 3 {
		t.Errorf("after the floor: %+v", got)
	}
	if got, err := store.After(ctx, 1); !isGone(err) {
		t.Errorf("before the floor: %+v %v", got, err)
	}
	if got := must[[]server.StoredEvent](t)(store.After(ctx, 5)); len(got) != 0 {
		t.Errorf("after the last: %+v", got)
	}
	// a deleted account leaves nothing: neither its events nor its counts in what several were told. L-5.7-7
	told := func(counts map[string]int64) map[string]any {
		return map[string]any{"id": "m_1", "unread": counts, "unread_quiet": maps.Clone(counts)}
	}
	hers := told(map[string]int64{"lea": 2, "noa": 1})
	for _, e := range []server.StoredEvent{{Event: "save", User: "lea"}, {Event: "message", Data: hers}, {Event: "save", User: "noa"}} {
		if err := store.Add(ctx, e, 3, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Forget(ctx, "lea"); err != nil {
		t.Fatal(err)
	}
	stands(8, 5)
	got := must[[]server.StoredEvent](t)(store.After(ctx, 5))
	if len(got) != 2 || got[0].Seq != 7 || got[0].ID != "s_7" || got[1].Seq != 8 || got[1].User != "noa" {
		t.Fatalf("without the account: %+v", got)
	}
	if left, _ := json.Marshal(got[0].Data); string(left) != `{"id":"m_1","unread":{"noa":1},"unread_quiet":{"noa":1}}` {
		t.Errorf("without the account: %s", left)
	}
	if len(hers["unread"].(map[string]int64)) != 2 {
		t.Error("what was emitted, which a stream may be reading, changed")
	}
	// fewer are kept from now on
	if err := store.Add(ctx, server.StoredEvent{Event: "sync"}, 1, id); err != nil {
		t.Fatal(err)
	}
	stands(9, 8)
	if epoch == "" || store.Epoch() != epoch {
		t.Errorf("its epoch: %q, then %q", epoch, store.Epoch())
	}
}

// ChangeLog is what a ChangeLog does, whatever keeps it; log is empty, and keeps the last 3 changes.
func ChangeLog(t *testing.T, log server.ChangeLog) {
	t.Helper()
	ctx := t.Context()
	epoch := log.Epoch()
	stands := func(last, floor int64) {
		t.Helper()
		if at, gone, err := log.State(ctx); err != nil || at != last || gone != floor {
			t.Errorf("it stands at %d, %d (%v), not %d, %d", at, gone, err, last, floor)
		}
	}
	stands(0, 0)
	made := []server.Change{{Kind: "added", Key: "a1", Platform: "switch"}, {Kind: "title", Key: "switch/0100", Platform: "switch"},
		{Kind: "added", Key: "a2", Platform: "ps5"}, {Kind: "removed", Key: "a1", Platform: "switch"}}
	for i, c := range made[:3] {
		if at := must[int64](t)(log.Record(ctx, c)); at != int64(i+1) {
			t.Errorf("at %d, not %d", at, i+1)
		}
	}
	stands(3, 0)
	apps := []string{"added", "removed"}
	for _, c := range []struct {
		after    int64
		kinds    []string
		platform string
		want     []server.Change
	}{
		{0, apps, "", []server.Change{made[0], made[2]}}, {0, apps, "switch", made[:1]}, {0, []string{"title"}, "", made[1:2]},
		{1, apps, "", made[2:3]}, {3, apps, "", nil}, {9, apps, "", nil}, {0, nil, "", nil},
	} {
		if got := must[[]server.Change](t)(log.Since(ctx, c.after, c.kinds, c.platform)); !slices.Equal(got, c.want) {
			t.Errorf("%v of %q after %d: %+v", c.kinds, c.platform, c.after, got)
		}
	}
	must[int64](t)(log.Record(ctx, made[3]))
	stands(4, 1)
	if got, err := log.Since(ctx, 0, apps, ""); !isGone(err) {
		t.Errorf("before the floor: %+v %v", got, err)
	}
	if got := must[[]server.Change](t)(log.Since(ctx, 1, apps, "")); !slices.Equal(got, made[2:]) {
		t.Errorf("after the floor: %+v", got)
	}
	if epoch == "" || log.Epoch() != epoch {
		t.Errorf("its epoch: %q, then %q", epoch, log.Epoch())
	}
}
