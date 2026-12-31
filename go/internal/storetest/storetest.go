// SPDX-License-Identifier: MIT

// Package storetest is what the server's stores do, whatever keeps what they hold: the tests of the stores in memory and
// of those in files.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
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
		m, err := store.Add(ctx, server.StoredMessage{ID: id, Sender: "server", By: "ada", User: user, ClientID: "c" + id, Created: at, Body: id}, to, nil)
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
	again, err := store.Add(ctx, server.StoredMessage{ID: "z", Sender: "server", By: "ada", ClientID: "ca", User: "lea"}, nil, nil)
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
	if _, err := store.Add(ctx, server.StoredMessage{ID: "f", ClientID: "cf", User: "noa", Created: at.Add(time.Hour), Expires: at.Add(2 * time.Hour)}, nil, nil); err != nil {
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

// RichMessages is what a MessageStore does of what a message holds beyond its text, whatever keeps it; open gives an
// empty store.
func RichMessages(t *testing.T, open func(t *testing.T) server.MessageStore) {
	t.Helper()
	ctx := context.Background()
	days := []time.Time{time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC), time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)}
	minute, next := time.Date(2026, 12, 22, 18, 42, 0, 0, time.UTC), time.Date(2026, 12, 22, 18, 43, 0, 0, time.UTC)
	type shelf struct {
		*testing.T
		server.MessageStore
		add   func(m server.StoredMessage, to ...string) server.StoredMessage
		ok    func(err error)
		wrote func(what, id string, want ...server.Recipient)
	}
	run := func(name string, test func(s shelf)) {
		t.Run(name, func(t *testing.T) {
			s, n := shelf{T: t, MessageStore: open(t)}, 0
			s.ok = func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			s.add = func(m server.StoredMessage, to ...string) server.StoredMessage {
				t.Helper()
				n++
				m.ID, m.ClientID, m.Sender, m.By, m.Body = fmt.Sprint("m_", n), fmt.Sprint("c", n), "server", "ada", "Hello"
				if m.Created.IsZero() {
					m.Created = days[0]
				}
				kept, err := s.Add(ctx, m, to, nil)
				s.ok(err)
				return kept
			}
			s.wrote = func(what, id string, want ...server.Recipient) {
				t.Helper()
				if got, err := s.Recipients(ctx, id); err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("%s: %+v, not %+v (%v)", what, got, want, err)
				}
			}
			test(s)
		})
	}
	run("the consoles a message was chosen for", func(s shelf) { // L-5.9-48, L-5.9-51
		console := server.Target{Console: "console-1", Homebrew: "org.example.shelf", Device: "Switch"}
		notes, other := console, console
		notes.Homebrew, other.Console, other.Device = "org.example.notes", "console-2", "Deck"
		put := func(id, user string, targets []server.Target) {
			s.Helper()
			_, err := s.Add(ctx, server.StoredMessage{ID: id, ClientID: "c" + id, Sender: "server", User: user, Created: days[0], Body: "Hello"}, nil, targets)
			s.ok(err)
		}
		expect := func(what, user string, want map[string][]server.Target) {
			s.Helper()
			if got, err := s.Targets(ctx, user); err != nil || !reflect.DeepEqual(got, want) {
				s.Errorf("%s: %+v, not %+v (%v)", what, got, want, err)
			}
		}
		put("a", "lea", []server.Target{console, notes, other})
		put("b", "ada", []server.Target{console})
		put("c", "lea", nil)
		expect("of an account", "lea", map[string][]server.Target{"a": {console, notes, other}})
		s.ok(s.Untarget(ctx, server.TelemetryKey{User: "lea", Console: console.Console, Homebrew: console.Homebrew}))
		expect("one console by one app", "", map[string][]server.Target{"a": {notes, other}, "b": {console}})
		s.ok(s.Untarget(ctx, server.TelemetryKey{}))
		expect("all of them", "", map[string][]server.Target{"a": {}, "b": {}})
		s.ok(s.Forget(ctx, "ada"))
		expect("an account forgotten", "", map[string][]server.Target{"a": {}})
	})
	run("a message is kept whole", func(s shelf) {
		run := []lantern.Run{{Text: "Message 1\nof <two> lines", Bold: true}}
		said := s.add(server.StoredMessage{User: "lea", Display: "banner", Expires: days[2],
			Rich:    []lantern.MessageBlock{lantern.TextBlock{Kind: "paragraph", Runs: run}.MessageBlock()},
			Actions: []lantern.MessageAction{lantern.Button{Kind: "link", URL: "https://games.example.org/", Label: "Été"}.MessageAction()}})
		mine, err := s.View(ctx, "lea")
		if err != nil || len(mine) != 1 || !mine[0].SameContent(said) || mine[0].Display != "banner" || len(mine[0].Rich) != 1 || len(mine[0].Actions) != 1 {
			s.Fatalf("%+v %v", mine, err)
		}
		if got := lantern.ReadButton(mine[0].Actions[0]); got.Label != "Été" {
			s.Errorf("%+v", got)
		}
		for name, other := range map[string]func(m *server.StoredMessage){
			"display": func(m *server.StoredMessage) { m.Display = "poster" }, "image": func(m *server.StoredMessage) { m.Image = "a" },
			"rich": func(m *server.StoredMessage) { m.Rich = nil }, "actions": func(m *server.StoredMessage) { m.Actions = nil },
		} {
			m := said
			if other(&m); m.SameContent(said) {
				s.Errorf("another %s is the same content", name)
			}
		}
	})
	// L-5.9-46
	run("an answer is the account's last", func(s shelf) {
		said, asked := s.add(server.StoredMessage{}, "lea", "ada"), s.add(server.StoredMessage{User: "lea", Created: days[1]})
		answer := func(user, id, choice string, at time.Time, want bool) {
			s.Helper()
			if changed, err := s.Answer(ctx, user, id, choice, at); err != nil || changed != want {
				s.Errorf("%s answers %s: %v %v", user, choice, changed, err)
			}
		}
		answers := func(user string, want map[string]string) {
			s.Helper()
			if got, err := s.Answers(ctx, user); err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
				s.Errorf("the answers of %s: %v, not %v (%v)", user, got, want, err)
			}
		}
		answers("lea", nil)
		answer("lea", said.ID, "yes", minute, true)
		answer("lea", said.ID, "yes", next, false) // and its time stays
		answer("ada", said.ID, "no", minute, true)
		answer("lea", asked.ID, "a", minute, true)
		s.wrote("answered", said.ID, server.Recipient{User: "ada", Choice: "no", Answered: minute}, server.Recipient{User: "lea", Choice: "yes", Answered: minute})
		answer("lea", said.ID, "no", next, true)
		answers("lea", map[string]string{said.ID: "no", asked.ID: "a"})
		answers("ada", map[string]string{said.ID: "no"})
		answer("lea", "m_none", "yes", minute, false)
		s.ok(s.Purge(ctx, days[0], days[0]))
		answers("lea", map[string]string{asked.ID: "a"})
		s.wrote("purged", said.ID)
	})
	// L-5.9-53, L-5.9-57, L-5.9-58
	run("what was seen is kept for who agreed", func(s shelf) {
		said := s.add(server.StoredMessage{}, "lea", "ada")
		shares := func(user string, want bool) {
			s.Helper()
			if got, err := s.SharesViews(ctx, user); err != nil || got != want {
				s.Errorf("%s shares: %v %v", user, got, err)
			}
		}
		ada, lea := server.Recipient{User: "ada"}, server.Recipient{User: "lea", Views: true}
		s.ok(s.Saw(ctx, "lea", []string{said.ID}, minute))
		shares("lea", false)
		s.ok(s.ShareViews(ctx, "lea", true))
		s.ok(s.ShareViews(ctx, "lea", true))
		shares("lea", true)
		shares("ada", false)
		s.wrote("nothing from before", said.ID, ada, lea)
		s.ok(s.Saw(ctx, "lea", []string{said.ID, "m_none"}, minute))
		s.ok(s.Saw(ctx, "lea", []string{said.ID}, next)) // the first time alone
		s.wrote("seen", said.ID, ada, server.Recipient{User: "lea", Views: true, Seen: minute})
		s.ok(s.ShareViews(ctx, "lea", false))
		s.ok(s.ShareViews(ctx, "lea", true))
		s.wrote("erased with the agreement", said.ID, ada, lea)
		s.ok(s.Saw(ctx, "lea", []string{said.ID}, next))
		s.ok(s.ShareViews(ctx, "ada", true))
		s.ok(s.StopViews(ctx))
		shares("lea", false)
		shares("ada", false)
		s.ok(s.ShareViews(ctx, "lea", true))
		s.wrote("all erased", said.ID, ada, lea)
	})
	// L-5.9-59: who removed it is listed as any other
	run("whom it was written to", func(s shelf) {
		said, mine := s.add(server.StoredMessage{}, "lea", "ada"), s.add(server.StoredMessage{User: "lea"})
		if _, err := s.Answer(ctx, "lea", said.ID, "yes", minute); err != nil {
			s.Fatal(err)
		}
		s.ok(s.Hide(ctx, "lea", said.ID))
		s.ok(s.Hide(ctx, "lea", said.ID))
		s.ok(s.Hide(ctx, "lea", mine.ID))
		s.ok(s.Hide(ctx, "bob", said.ID)) // it never had it
		s.wrote("an announcement", said.ID, server.Recipient{User: "ada"}, server.Recipient{User: "lea", Choice: "yes", Answered: minute})
		s.wrote("a conversation", mine.ID, server.Recipient{User: "lea"})
		s.wrote("none", "m_none")
	})
	run("an account deleted leaves nothing", func(s shelf) {
		said, gone := s.add(server.StoredMessage{}, "lea", "ada"), s.add(server.StoredMessage{}, "lea", "ada")
		s.ok(s.ShareViews(ctx, "lea", true))
		s.ok(s.Saw(ctx, "lea", []string{said.ID}, minute))
		if _, err := s.Answer(ctx, "lea", said.ID, "yes", minute); err != nil {
			s.Fatal(err)
		}
		s.ok(s.Hide(ctx, "lea", gone.ID))
		s.ok(s.Forget(ctx, "lea"))
		s.wrote("forgotten", said.ID, server.Recipient{User: "ada"})
		s.wrote("forgotten where it had removed it", gone.ID, server.Recipient{User: "ada"})
		answers, err := s.Answers(ctx, "lea")
		if shares, _ := s.SharesViews(ctx, "lea"); shares || err != nil || len(answers) != 0 {
			s.Errorf("%v %v %v", shares, answers, err)
		}
	})
	// L-5.9-36
	run("an image goes with its last message", func(s shelf) {
		images := make([]server.StoredImage, 3)
		data := make([][]byte, 3)
		for n := range images {
			data[n] = append([]byte("\x89PNG"), byte(n))
			images[n] = server.StoredImage{SHA256: lantern.SHA256Hex(data[n]), Type: "image/png", Width: 128, Height: 72, Size: 5}
		}
		keep := func(n int, at time.Time) { s.Helper(); s.ok(s.KeepImage(ctx, images[n], data[n], at)) }
		has := func(what string, want ...bool) {
			s.Helper()
			for n, held := range want {
				image, err := s.Image(ctx, images[n].SHA256)
				raw, err2 := s.ImageData(ctx, images[n].SHA256)
				if err != nil || err2 != nil || (image != nil) != held || (raw != nil) != held || held && (*image != images[n] || string(raw) != string(data[n])) {
					s.Errorf("%s: image %d: %+v %q (%v %v)", what, n, image, raw, err, err2)
				}
			}
		}
		keep(0, days[0])
		keep(1, days[0])
		has("kept", true, true, false)
		if _, err := s.Add(ctx, server.StoredMessage{ID: "m_x", ClientID: "cx", Sender: "server", User: "lea", Created: days[0], Image: images[2].SHA256}, nil, nil); !errors.Is(err, server.ErrNoImage) {
			s.Errorf("an image it does not have: %v", err)
		}
		if every, err := s.Every(ctx, ""); err != nil || len(every) != 0 {
			s.Errorf("kept: %+v %v", every, err)
		}
		s.add(server.StoredMessage{User: "lea", Image: images[0].SHA256})
		s.add(server.StoredMessage{Image: images[0].SHA256, Created: days[1]}, "ada")
		if mine, err := s.View(ctx, "lea"); err != nil || len(mine) != 1 || mine[0].Image != images[0].SHA256 {
			s.Errorf("%+v %v", mine, err)
		}
		s.ok(s.SweepImages(ctx, days[0]))
		has("it came then, not before", true, true)
		keep(1, days[1]) // it comes again: a day more
		s.ok(s.Purge(ctx, days[0], days[0]))
		s.ok(s.SweepImages(ctx, days[1]))
		has("an announcement holds the first", true, true)
		s.ok(s.Purge(ctx, days[1], days[0]))
		s.ok(s.SweepImages(ctx, days[0]))
		has("its last message is gone", false, true)
		s.ok(s.SweepImages(ctx, days[2]))
		has("no message ever named the second", false, false)
	})
}

// Telemetry is what a TelemetryStore does, whatever keeps it; store is empty.
func Telemetry(t *testing.T, store server.TelemetryStore) {
	t.Helper()
	ctx := context.Background()
	shelf := server.TelemetryKey{User: "lea", Console: "Q7rT2mXv9KpLw4ZsB1nYcE", Homebrew: "org.example.shelf"}
	entry := server.StoredTelemetry{TelemetryKey: shelf, Platform: "switch", Consent: "Zk3vQ0s1T9bXhR7mWc2LpA",
		Received: time.Date(2026, 12, 22, 19, 30, 0, 0, time.UTC), Device: "Living room Switch", DeviceID: "d_1",
		Uses: []string{"view", "history"}, Sections: []string{"system"}, Refused: []string{"play"}, Stopped: []string{"messages"},
		Size: 64, HistorySize: 32, Since: "2026-12-01", HistoryDays: lantern.NoLimit, RankingsAccounts: 5}
	document, history := `{"app":{"name":"Étagère","version":"2.7.0"}}`, `{"changes":[],"play":{"2026-W51":{"0100ABCD00010000":340}}}`
	save := func(e server.StoredTelemetry, document, history string) server.StoredTelemetry {
		t.Helper()
		var held []byte
		if history != "" {
			held = []byte(history)
		}
		kept, err := store.Save(ctx, e, []byte(document), held)
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
	// holds is whether the entries of user are these, the first received first.
	holds := func(what, user string, want ...server.StoredTelemetry) {
		t.Helper()
		got, err := store.Entries(ctx, user)
		if err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %+v, not %+v (%v)", what, got, want, err)
		}
	}
	// has is whether the document, the history and the ended agreement of key are these, "" being none.
	has := func(what string, key server.TelemetryKey, document, history, ended string) {
		t.Helper()
		d, err1 := store.Document(ctx, key)
		h, err2 := store.History(ctx, key)
		e, err3 := store.Ended(ctx, key)
		if string(d) != document || string(h) != history || (d == nil) != (document == "") || (h == nil) != (history == "") || e != ended ||
			err1 != nil || err2 != nil || err3 != nil {
			t.Errorf("%s: %s, %s, %q (%v %v %v)", what, d, h, e, err1, err2, err3)
		}
	}
	drop := func(key server.TelemetryKey, ended string) {
		t.Helper()
		if err := store.Drop(ctx, key, ended); err != nil {
			t.Fatal(err)
		}
	}

	kept := save(entry, document, history)
	if entry.Seq = kept.Seq; kept.Seq <= 0 || fmt.Sprint(kept) != fmt.Sprint(entry) {
		t.Errorf("kept: %+v", kept)
	}
	entry.Seq = 0
	holds("everyone's", "", kept)
	holds("lea's", "lea", kept)
	holds("ada's", "ada")
	has("whole", shelf, document, history, "")
	ofAda := shelf
	ofAda.User = "ada"
	has("another account's", ofAda, "", "", "")
	limited := kept
	limited.HistoryDays, limited.Since, limited.Refused, limited.Stopped, limited.RankingsAccounts = 30, "", nil, nil, 0
	save(limited, "{}", "")
	holds("saved again, in its place", "", limited)
	has("without a history", shelf, "{}", "", "")

	other := entry
	other.Homebrew = "org.example.frostline"
	second := save(other, "{}", "")
	changed := kept
	changed.Uses = []string{"view"}
	save(changed, "{}", "") // a choice stopped: received no later
	holds("received no later", "", changed, second)
	again := changed
	again.Seq = 0
	again = save(again, "{}", "")
	holds("received again, last", "", second, again)
	drop(shelf, "")
	has("dropped, and nobody stopped it", shelf, "", "", "")
	if next := save(entry, document, history); next.Seq <= again.Seq || again.Seq <= second.Seq {
		t.Errorf("an order given once is given again: %d, %d, %d", second.Seq, again.Seq, next.Seq)
	}

	drop(shelf, entry.Consent)
	has("an agreement that ended", shelf, "", "", entry.Consent)
	has("another account's", ofAda, "", "", "")
	entry.Consent = "b8NwYf6JrD1uEo5SaHi7Mg"
	save(entry, "{}", "")
	has("a new agreement", shelf, "{}", "", "")

	// ranked is whether the rankings kept are these, "" being none.
	ranked := func(want string) {
		t.Helper()
		if got, err := store.Rankings(ctx); err != nil || string(got) != want || (got == nil) != (want == "") {
			t.Errorf("rankings: %s, not %s (%v)", got, want, err)
		}
	}
	keep := func(rankings []byte) {
		t.Helper()
		if err := store.KeepRankings(ctx, rankings); err != nil {
			t.Fatal(err)
		}
	}
	ranked("")
	keep(nil)
	keep([]byte(`{"accounts":1}`))
	keep([]byte(`{"accounts":2}`))
	ranked(`{"accounts":2}`)

	hers := entry
	hers.User = "ada"
	hers = save(hers, "{}", "")
	drop(shelf, entry.Consent)
	if err := store.Forget(ctx, "lea"); err != nil {
		t.Fatal(err)
	}
	holds("an account deleted", "", hers)
	has("what it stopped", shelf, "", "", "")
	ranked(`{"accounts":2}`) // they name nobody
	keep(nil)
	ranked("")
}

// AppBackups is what an AppBackupStore does, whatever keeps it; store is empty.
func AppBackups(t *testing.T, store server.AppBackupStore) {
	t.Helper()
	ctx := context.Background()
	keep := func(user, id string, data string) lantern.AppBackup {
		t.Helper()
		b := lantern.AppBackup{Schema: new(int64), Platform: "switch", Homebrew: "org.example.frostline", BackupID: id, Created: "2026-12-22T19:30:00Z",
			Size: int64(len(data)), SHA256: lantern.SHA256Hex([]byte(data)), Device: "Léa's Switch", DeviceID: "d_1",
			Encryption: lantern.AppEncryption{Scheme: lantern.AppScheme, KeyID: "0a1b2c3d4e5f6071"}}
		if err := store.Keep(ctx, user, b, []byte(data)); err != nil {
			t.Fatal(err)
		}
		b.Schema = nil
		return b
	}
	backups := func(user string) (ids []string) {
		t.Helper()
		kept, err := store.Backups(ctx, user)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.IsSortedFunc(kept, func(a, b server.StoredAppBackup) int { return int(a.Seq - b.Seq) }) {
			t.Errorf("not the oldest first: %+v", kept)
		}
		for _, b := range kept {
			ids = append(ids, b.Backup.BackupID)
		}
		return ids
	}
	archive := func(user, id string) (string, bool) {
		t.Helper()
		file, ok, err := store.Archive(ctx, user, id)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			return "", false
		}
		r, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		data, err := io.ReadAll(r)
		if err != nil || file.Size != int64(len(data)) || file.SHA256 != lantern.SHA256Hex(data) {
			t.Errorf("%s: %d bytes, %+v, %v", id, len(data), file, err)
		}
		return string(data), true
	}
	if ids := backups("lea"); len(ids) != 0 {
		t.Errorf("not empty: %v", ids)
	}
	first := keep("lea", "b_1", "one")
	keep("noa", "b_2", "two")
	keep("lea", "b_3", "")
	keep("lea", "b_4", "four")
	kept, err := store.Backups(ctx, "lea")
	if err != nil || len(kept) != 3 || !reflect.DeepEqual(kept[0].Backup, first) {
		t.Fatalf("kept %+v, not %+v: %v", kept, first, err)
	}
	if data, ok := archive("lea", "b_1"); !ok || data != "one" {
		t.Errorf("read back: %q, %v", data, ok)
	}
	if data, ok := archive("lea", "b_3"); !ok || data != "" {
		t.Errorf("read back an empty one: %q, %v", data, ok)
	}
	if _, ok := archive("lea", "b_2"); ok {
		t.Error("another account's given")
	}
	if err := store.Drop(ctx, "lea", []string{"b_1", "b_2", "b_9"}); err != nil {
		t.Fatal(err)
	}
	if ids := backups("lea"); !slices.Equal(ids, []string{"b_3", "b_4"}) {
		t.Errorf("after a drop: %v", ids)
	}
	if _, ok := archive("lea", "b_1"); ok {
		t.Error("the bytes of an erased one")
	}
	last := kept[2].Seq
	keep("lea", "b_5", "five")
	if kept, err = store.Backups(ctx, "lea"); err != nil || kept[len(kept)-1].Seq <= last {
		t.Errorf("an order given again: %+v %v", kept, err)
	}
	// The parts and versions are erased for every account, the backups stay (L-9.5-32, L-9.5-36).
	version := "1.5.0"
	told := lantern.AppBackup{Platform: "switch", Homebrew: "org.example.frostline", BackupID: "b_6", Created: "2026-12-22T19:30:00Z",
		Size: 3, SHA256: lantern.SHA256Hex([]byte("six")), Device: "Léa's Switch", DeviceID: "d_1",
		Encryption: lantern.AppEncryption{Scheme: lantern.AppScheme, KeyID: "0a1b2c3d4e5f6071"},
		Parts:      []string{"activity", "settings"}, AppVersion: &version}
	if err := store.Keep(ctx, "noa", told, []byte("six")); err != nil {
		t.Fatal(err)
	}
	if kept, err = store.Backups(ctx, "noa"); err != nil || len(kept) != 2 || !reflect.DeepEqual(kept[1].Backup, told) {
		t.Fatalf("kept %+v, not %+v: %v", kept, told, err)
	}
	for range 2 {
		if err := store.ForgetParts(ctx); err != nil {
			t.Fatal(err)
		}
	}
	told.Parts, told.AppVersion = nil, nil
	if kept, err = store.Backups(ctx, "noa"); err != nil || len(kept) != 2 || !reflect.DeepEqual(kept[1].Backup, told) {
		t.Errorf("after the parts were forgotten: %+v, %v", kept, err)
	}
	if data, ok := archive("noa", "b_6"); !ok || data != "six" {
		t.Errorf("its bytes: %q, %v", data, ok)
	}
	if err := store.Drop(ctx, "noa", []string{"b_6"}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := store.Forget(ctx, "lea"); err != nil {
			t.Fatal(err)
		}
	}
	if len(backups("lea")) != 0 || !slices.Equal(backups("noa"), []string{"b_2"}) {
		t.Errorf("forgotten: %v of lea's, %v of noa's", backups("lea"), backups("noa"))
	}
}
