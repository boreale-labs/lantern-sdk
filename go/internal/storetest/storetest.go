// SPDX-License-Identifier: MIT

// Package storetest is what the server's stores do, whatever keeps what they hold: the tests of the stores in memory and
// of those in files.
package storetest

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/boreale-labs/lantern-sdk/go/server"
)

// Activity is what an ActivityStore does, whatever keeps it; store is empty.
func Activity(t *testing.T, store server.ActivityStore) {
	t.Helper()
	ctx, at := context.Background(), time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	add := func(item server.StoredActivity, since time.Time) bool {
		t.Helper()
		kept, err := store.Add(ctx, item, since)
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
	count := func(user string) int {
		items, err := store.Activity(ctx, user, time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		return len(items)
	}
	item := server.StoredActivity{ID: "a_1", User: "lea", Kind: "download", Time: at, DeviceID: "d_1", Platform: "switch", TitleID: "0100AB1200010000"}
	if !add(item, at.Add(-time.Hour)) || add(item, at.Add(-time.Hour)) || !add(item, at) {
		t.Error("the same download within since is one")
	}
	other := item
	other.DeviceID = "d_2"
	save := item
	save.Kind = "save"
	if !add(other, time.Time{}) || !add(save, time.Time{}) || !add(save, time.Time{}) {
		t.Error("another device's, and another kind")
	}
	items, _ := store.Activity(ctx, "lea", at.Add(-time.Second))
	if !slices.IsSortedFunc(items, func(a, b server.StoredActivity) int { return int(b.Seq - a.Seq) }) || len(items) != 5 {
		t.Errorf("not the newest first: %+v", items)
	}
	if items, _ = store.Activity(ctx, "lea", at); len(items) != 0 {
		t.Error("items of since itself")
	}
	for i := range server.ActivityLimit + 5 {
		add(server.StoredActivity{ID: fmt.Sprint(i), User: "noa", Kind: "save", Time: at.Add(time.Hour)}, at)
	}
	if n := count("noa"); n != server.ActivityLimit {
		t.Errorf("%d items kept", n)
	}
	if err := store.Purge(ctx, at); err != nil || count("lea") != 0 || count("noa") != server.ActivityLimit {
		t.Error("purged", err)
	}
	if err := store.Forget(ctx, "noa"); err != nil || count("noa") != 0 {
		t.Error("forgotten", err)
	}
}

// Messages is what a MessageStore does, whatever keeps it; store is empty.
func Messages(t *testing.T, store server.MessageStore) {
	t.Helper()
	ctx, at := context.Background(), time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	add := func(id, user string, to ...string) server.StoredMessage {
		t.Helper()
		m, err := store.Add(ctx, server.StoredMessage{ID: id, Sender: "server", By: "ada", User: user, ClientID: "c" + id, Created: at, Body: id}, to)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	list := func(messages []server.StoredMessage, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, m := range messages {
			out += m.ID
		}
		return out
	}
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %q, not %q", what, got, want)
		}
	}
	a := add("a", "lea")
	b := add("b", "", "lea", "noa")
	add("c", "noa")
	add("d", "lea")
	if a.Seq <= 0 || b.Seq <= a.Seq {
		t.Errorf("the order: %d, %d", a.Seq, b.Seq)
	}
	again, err := store.Add(ctx, server.StoredMessage{ID: "z", Sender: "server", By: "ada", ClientID: "ca", User: "lea"}, nil)
	if err != nil || again.ID != "a" {
		t.Errorf("the same client id: %+v %v", again, err)
	}
	if m, err := store.Find(ctx, "server", "ada", "ca"); err != nil || m == nil || m.ID != "a" {
		t.Errorf("found: %+v %v", m, err)
	}
	if m, err := store.Find(ctx, "account", "ada", "ca"); err != nil || m != nil {
		t.Errorf("another sender's: %+v %v", m, err)
	}
	expect("lea's view", list(store.View(ctx, "lea")), "abd")
	expect("noa's view", list(store.View(ctx, "noa")), "bc")
	expect("everything", list(store.Every(ctx, "")), "abcd")
	expect("lea's conversation", list(store.Every(ctx, "lea")), "ad")
	for _, step := range []struct {
		seq  int64
		want bool
	}{{b.Seq, true}, {a.Seq, false}, {b.Seq, false}} {
		if changed, err := store.MarkRead(ctx, "lea", step.seq); err != nil || changed != step.want {
			t.Errorf("read up to %d: %v %v", step.seq, changed, err)
		}
	}
	if seq, _ := store.ReadUpTo(ctx, "lea"); seq != b.Seq {
		t.Errorf("read up to %d", seq)
	}
	for _, id := range []string{"a", "b", "c"} { // c is noa's: nothing of it changes
		if err := store.Hide(ctx, "lea", id); err != nil {
			t.Fatal(err)
		}
	}
	expect("lea's view, some removed", list(store.View(ctx, "lea")), "d")
	expect("noa's view", list(store.View(ctx, "noa")), "bc")
	expect("everything", list(store.Every(ctx, "")), "abcd")
	add("e", "", "lea")
	if err := store.Trim(ctx, "", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.Trim(ctx, "lea", 5); err != nil {
		t.Fatal(err)
	}
	expect("one announcement kept", list(store.Every(ctx, "")), "acde")
	if _, err := store.Add(ctx, server.StoredMessage{ID: "f", ClientID: "cf", User: "noa", Created: at.Add(time.Hour), Expires: at.Add(2 * time.Hour)}, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Forget(ctx, "lea"); err != nil {
		t.Fatal(err)
	}
	expect("lea forgotten", list(store.Every(ctx, "")), "cef")
	expect("and out of the announcement", list(store.View(ctx, "lea")), "")
	if seq, _ := store.ReadUpTo(ctx, "lea"); seq != 0 {
		t.Errorf("what lea read: %d", seq)
	}
	if err := store.Purge(ctx, at, at); err != nil {
		t.Fatal(err)
	}
	expect("created until then purged", list(store.Every(ctx, "")), "f")
	if err := store.Purge(ctx, at, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	expect("expired purged", list(store.Every(ctx, "")), "")
}
