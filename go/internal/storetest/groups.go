// SPDX-License-Identifier: MIT

package storetest

import (
	"reflect"
	"slices"
	"testing"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

// Groups is what every server.GroupStore does; open gives an empty one.
func Groups(t *testing.T, open func(t *testing.T) server.GroupStore) {
	ctx := t.Context()
	store := open(t)
	is := func(got, want any) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%v, not %v", got, want)
		}
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	change := func() int64 {
		t.Helper()
		n, err := store.Change(ctx)
		ok(err)
		return n
	}
	kept := func(user string) []string {
		t.Helper()
		documents, err := store.Documents(ctx, user)
		ok(err)
		out := []string{}
		for _, d := range documents {
			out = append(out, d.Homebrew+" "+d.DeviceID+" "+d.Name+" "+d.Sealed)
		}
		slices.Sort(out)
		return out
	}
	doc := func(user, homebrew, device, name, sealed string, seq int64) server.StoredGroupDocument {
		return server.StoredGroupDocument{User: user, Homebrew: homebrew, DeviceID: device, Name: name, Seq: seq, Sealed: sealed}
	}
	start := change() // MemoryGroups starts from the clock
	ok(store.Keep(ctx, []server.StoredGroupDocument{doc("lea", "a.one", "d_1", "day", "x", 1), doc("lea", "a.one", "d_2", "day", "y", 1),
		doc("lea", "a.two", "d_1", "day", "z", 1), doc("noa", "a.one", "d_3", "day", "w", 1)}))
	is(change(), start+4)
	ok(store.Keep(ctx, []server.StoredGroupDocument{doc("lea", "a.one", "d_1", "day", "x2", 2)})) // in place of the other (L-28-6)
	is(kept("lea"), []string{"a.one d_1 day x2", "a.one d_2 day y", "a.two d_1 day z"})
	documents, err := store.Documents(ctx, "lea")
	ok(err)
	for _, d := range documents {
		if d.Sealed == "x2" {
			is([]int64{d.Seq, d.Change}, []int64{2, start + 5})
		}
	}
	users, err := store.Users(ctx)
	ok(err)
	slices.Sort(users)
	is(users, []string{"lea", "noa"})
	ok(store.Saw(ctx, "d_1", "2026-11-07T11:00:00Z"))
	ok(store.Saw(ctx, "d_1", "2026-11-07T11:01:00Z"))
	seen := func(device string) string {
		t.Helper()
		at, err := store.Seen(ctx, device)
		ok(err)
		return at
	}
	is(seen("d_1"), "2026-11-07T11:01:00Z")
	is(seen("d_9"), "")
	ok(store.Erase(ctx, "lea", "a.one", "d_1"))
	is(kept("lea"), []string{"a.one d_2 day y", "a.two d_1 day z"})
	ok(store.Erase(ctx, "lea", "", "d_1"))
	is(seen("d_1"), "") // nothing of it is left
	ok(store.Erase(ctx, "lea", "a.one", ""))
	is(kept("lea"), []string{})
	is(kept("noa"), []string{"a.one d_3 day w"})
	ok(store.Clear(ctx))
	users, err = store.Users(ctx)
	ok(err)
	is(len(users), 0)
	is(change(), start+5) // never one given before
}
