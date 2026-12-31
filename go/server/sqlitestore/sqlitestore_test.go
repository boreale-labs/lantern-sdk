// SPDX-License-Identifier: MIT

package sqlitestore_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

func TestTheContracts(t *testing.T) {
	storetest.Activity(t, openActivity(t, filepath.Join(t.TempDir(), "activity")))
	storetest.Messages(t, openMessages(t, filepath.Join(t.TempDir(), "messages")))
	storetest.RichMessages(t, func(t *testing.T) server.MessageStore { return openMessages(t, filepath.Join(t.TempDir(), "messages")) })
	storetest.Telemetry(t, openTelemetry(t, filepath.Join(t.TempDir(), "telemetry")))
}

var (
	ctx = context.Background()
	at  = time.Date(2026, 11, 7, 11, 0, 0, 0, time.UTC)
)

// What the Python side writes (typescript/test/fixtures/sqlite_cross.py), and what is written here for it to read.
var (
	deeds = []server.StoredActivity{ // the oldest first
		{ID: "a_1", User: "lea", Kind: "download", Time: at, Device: "console", DeviceID: "d_1", Platform: "switch",
			TitleID: "0100000000000001", Name: "Frostline", Seq: 1},
		{ID: "a_2", User: "lea", Kind: "signed_out", Time: at.Add(30 * time.Minute), Device: "tablet", DeviceID: "d_2", Seq: 2},
	}
	letter = server.StoredMessage{ID: "m_1", Sender: "account", By: "lea", User: "lea", ClientID: "client-0000000001", Created: at,
		Body: "Is it coming?\nThanks", Language: "en", Device: "console", Seq: 1,
		Subject: &server.Subject{Kind: "title", Platform: "switch", ID: "0100000000000001"}}
	notice = server.StoredMessage{ID: "m_2", Sender: "server", By: "ada", ClientID: "client-0000000002",
		Created: at.Add(30 * time.Minute), Body: "Tonight.", Level: "important", Author: "Ada", Seq: 2,
		Expires: time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)}
	console = server.StoredTelemetry{TelemetryKey: server.TelemetryKey{User: "lea", Console: "k7Xc2Rj9TqLw4VbZs81NfA", Homebrew: "org.example.exampleshelf"},
		Platform: "switch", Consent: "Zk3vQ0s1T9bXhR7mWc2LpA", Received: time.Date(2026, 12, 22, 19, 30, 0, 0, time.UTC),
		Device: "Console du salon", DeviceID: "d_1",
		Uses: []string{"view", "history"}, Sections: []string{"system"}, Refused: []string{"apps", "play"}, Stopped: []string{"messages"},
		Size: 75, HistorySize: 120, Since: "2026-12-01", HistoryDays: lantern.NoLimit, Seq: 1}
	// The same console by another app, with no history yet.
	notes = func() server.StoredTelemetry {
		e := console
		e.Homebrew, e.Since, e.HistoryDays, e.HistorySize, e.Seq = "org.example.frostline-notes", "", 30, 0, 2
		return e
	}()
	// Another account's, which agreed to the rankings of 3 accounts or more.
	ranked = func() server.StoredTelemetry {
		e := notes
		e.User, e.Uses, e.HistoryDays, e.RankingsAccounts = "ada", []string{"rankings"}, 0, 3
		return e
	}()
	// A console whose user stopped it all.
	stopped = server.TelemetryKey{User: "lea", Console: "Hq3mUe5YpB0dWt6KoGx9Cr", Homebrew: "org.example.exampleshelf"}
)

const (
	consoleDocument = `{"app":{"name":"Étagère","version":"2.7.0"},"system":{"version":"23.0.1"}}`
	consoleHistory  = `{"changes":[{"day":"2026-12-01","part":"system","after":{"version":"23.0.1"}}],"play":{"2026-W51":{"0100ABCD00010000":340}}}`
	notesDocument   = `{"app":{}}`
	weekRankings    = `{"calculated":"2026-12-21","period":["2026-W48","2026-W51"],"accounts":3,"kinds":{"most-played":[["switch","0100ABCD00010000"]]}}`
)

func openActivity(t *testing.T, path string) *sqlitestore.Activity {
	t.Helper()
	store, err := sqlitestore.OpenActivity(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func openMessages(t *testing.T, path string) *sqlitestore.Messages {
	t.Helper()
	store, err := sqlitestore.OpenMessages(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

func openTelemetry(t *testing.T, path string) *sqlitestore.Telemetry {
	t.Helper()
	store, err := sqlitestore.OpenTelemetry(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	return store
}

// stores opens each store, and closes it at once.
var stores = map[string]func(path string) error{
	"accounts": func(path string) error {
		store, err := sqlitestore.OpenAccounts(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"requests": func(path string) error {
		store, err := sqlitestore.OpenRequests(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"sync": func(path string) error {
		store, err := sqlitestore.OpenSync(path, 0)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"activity": func(path string) error {
		store, err := sqlitestore.OpenActivity(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"messages": func(path string) error {
		store, err := sqlitestore.OpenMessages(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"offline": func(path string) error {
		store, err := sqlitestore.OpenOffline(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"events": func(path string) error {
		store, err := sqlitestore.OpenEvents(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
	"journal": func(path string) error {
		log, err := sqlitestore.OpenJournal(path, 0)
		if err != nil {
			return err
		}
		return log.Close()
	},
	"telemetry": func(path string) error {
		store, err := sqlitestore.OpenTelemetry(path)
		if err != nil {
			return err
		}
		return store.Close()
	},
}

// schemas are those of the stores whose schema is not 1.
var schemas = map[string]int{"accounts": 2}

func schemaOf(what string) int { return max(1, schemas[what]) }

func fillActivity(t *testing.T, path string) {
	t.Helper()
	store := openActivity(t, path)
	for _, deed := range deeds {
		deed.Seq = 0
		if kept, err := store.Add(ctx, deed, time.Time{}); err != nil || !kept {
			t.Fatal(kept, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkActivity(t *testing.T, path string) {
	t.Helper()
	store := openActivity(t, path)
	want := slices.Clone(deeds)
	slices.Reverse(want)
	if got, err := store.Activity(ctx, "lea", time.Time{}); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("read again: %+v %v", got, err)
	}
	if kept, err := store.Add(ctx, deeds[0], at.Add(-time.Hour)); err != nil || kept {
		t.Errorf("the same download, after a restart: %v %v", kept, err)
	}
}

func fillMessages(t *testing.T, path string) {
	t.Helper()
	store := openMessages(t, path)
	for _, m := range []server.StoredMessage{letter, notice} {
		want := m
		m.Seq = 0
		if got, err := store.Add(ctx, m, []string{"lea", "ada", "lea"}, nil); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("added: %+v %v", got, err)
		}
	}
	if _, err := store.MarkRead(ctx, "lea", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.Hide(ctx, "lea", "m_1"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkMessages(t *testing.T, path string) {
	t.Helper()
	store := openMessages(t, path)
	for what, view := range map[string]struct {
		got  func() ([]server.StoredMessage, error)
		want []server.StoredMessage
	}{
		"everything": {func() ([]server.StoredMessage, error) { return store.Every(ctx, "") }, []server.StoredMessage{letter, notice}},
		"lea's view": {func() ([]server.StoredMessage, error) { return store.View(ctx, "lea") }, []server.StoredMessage{notice}},
		"ada's view": {func() ([]server.StoredMessage, error) { return store.View(ctx, "ada") }, []server.StoredMessage{notice}},
		"noa's view": {func() ([]server.StoredMessage, error) { return store.View(ctx, "noa") }, nil},
	} {
		if got, err := view.got(); err != nil || !reflect.DeepEqual(got, view.want) {
			t.Errorf("%s: %+v %v", what, got, err)
		}
	}
	if seq, err := store.ReadUpTo(ctx, "lea"); err != nil || seq != 1 {
		t.Errorf("read up to %d %v", seq, err)
	}
	// An order given once is never given again, even with nothing left.
	if err := store.Purge(ctx, notice.Created, at); err != nil {
		t.Fatal(err)
	}
	if next, err := store.Add(ctx, letter, nil, nil); err != nil || next.Seq != 3 {
		t.Errorf("after a purge: %+v %v", next, err)
	}
}

// What the messages of fillRichMessages hold beyond a text.
var (
	picture = []byte("a picture")
	framed  = server.StoredImage{SHA256: lantern.SHA256Hex(picture), Type: "image/png", Width: 128, Height: 72, Size: 9}
	rich    = server.StoredMessage{ID: "m_1", Sender: "server", By: "ada", ClientID: "client-0000000001", Created: at.Add(30 * time.Minute),
		Body: "Été", Level: "quiet", Display: "list", Image: framed.SHA256, Seq: 1,
		Rich: []lantern.MessageBlock{lantern.TextBlock{Kind: "paragraph", Runs: []lantern.Run{{Text: "Été", Bold: true}}}.MessageBlock()},
		Actions: []lantern.MessageAction{lantern.Button{Kind: "answer",
			Choices: []lantern.Choice{{ID: "yes", Label: "Oui"}, {ID: "no", Label: "Non"}}}.MessageAction()}}
	told = []server.Recipient{{User: "ada"},
		{User: "lea", Views: true, Seen: at.Add(31 * time.Minute), Choice: "yes", Answered: at.Add(32 * time.Minute)}}
)

func fillRichMessages(t *testing.T, path string) {
	t.Helper()
	store := openMessages(t, path)
	unsaid := rich
	unsaid.Seq = 0
	_, err := store.Answer(ctx, "lea", "m_1", "no", at) // there is no such message yet
	errs := []error{err, store.KeepImage(ctx, framed, picture, at)}
	_, err = store.Add(ctx, unsaid, []string{"lea", "ada"}, nil)
	errs = append(errs, err, store.ShareViews(ctx, "lea", true), store.Saw(ctx, "lea", []string{"m_1"}, told[1].Seen))
	_, err = store.Answer(ctx, "lea", "m_1", "yes", told[1].Answered)
	if err := errors.Join(append(errs, err, store.Hide(ctx, "lea", "m_1"), store.Close())...); err != nil {
		t.Fatal(err)
	}
}

func checkRichMessages(t *testing.T, path string) {
	t.Helper()
	store := openMessages(t, path)
	got, err := store.Every(ctx, "")
	if err != nil || len(got) != 1 || !got[0].SameContent(rich) || got[0].ID != rich.ID || got[0].Image != rich.Image {
		t.Fatalf("read again: %+v %v", got, err)
	}
	if blocks, ok := lantern.ReadRich(got[0].Rich); !ok || !blocks[0].Runs[0].Bold || lantern.ReadButton(got[0].Actions[0]).Choices[1].Label != "Non" {
		t.Errorf("%+v", got[0])
	}
	if image, err := store.Image(ctx, framed.SHA256); err != nil || image == nil || *image != framed {
		t.Errorf("the image: %+v %v", image, err)
	}
	if data, err := store.ImageData(ctx, framed.SHA256); err != nil || !bytes.Equal(data, picture) {
		t.Errorf("its bytes: %q %v", data, err)
	}
	if to, err := store.Recipients(ctx, "m_1"); err != nil || !reflect.DeepEqual(to, told) {
		t.Errorf("whom it went to: %+v %v", to, err)
	}
}

// The consoles messages were chosen for: two, one and none, then the second stops.
var salon, deck = server.Target{Console: "k7Xc2Rj9TqLw4VbZs81NfA", Homebrew: "org.example.exampleshelf", Device: "Console du salon d'été"},
	server.Target{Console: "Hq3mUe5YpB0dWt6KoGx9Cr", Homebrew: "org.example.frostline-notes", Device: "Deck"}

func fillMessageTargets(t *testing.T, path string) {
	t.Helper()
	store := openMessages(t, path)
	for n, targets := range [][]server.Target{{salon, deck}, {deck}, nil} {
		m := server.StoredMessage{ID: fmt.Sprint("m_", n+1), Sender: "server", By: "ada", User: "lea",
			ClientID: fmt.Sprint("client-000000000", n+1), Created: time.Date(2026, 11, 7, 11, 30, 0, 0, time.UTC), Body: "Hello"}
		if _, err := store.Add(ctx, m, nil, targets); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Untarget(ctx, server.TelemetryKey{User: "lea", Console: deck.Console, Homebrew: deck.Homebrew}); err != nil {
		t.Fatal(err)
	}
}

func checkMessageTargets(t *testing.T, path string) {
	t.Helper()
	store := openMessages(t, path)
	got, err := store.Targets(ctx, "lea")
	if want := map[string][]server.Target{"m_1": {salon}, "m_2": {}}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, not %+v (%v)", got, want, err)
	}
	if every, err := store.Every(ctx, ""); err != nil || len(every) != 3 {
		t.Errorf("%d messages %v", len(every), err)
	}
}

// A file of before the messages that hold more than a text gains their tables, and its schema stays.
func TestAFileOfTextsAloneGainsTheOtherTables(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages")
	fillMessages(t, path)
	db := raw(t, path)
	for _, table := range []string{"parts", "removed", "answers", "seen", "views", "images", "targets"} {
		if _, err := db.Exec("DROP TABLE message_" + table); err != nil {
			t.Fatal(err)
		}
	}
	store := openMessages(t, path)
	if err := store.KeepImage(ctx, framed, picture, at); err != nil {
		t.Fatal(err)
	}
	more := rich
	more.ID, more.ClientID, more.Seq = "m_3", "client-0000000003", 0
	if _, err := store.Add(ctx, more, []string{"lea"}, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Targets(ctx, ""); err != nil || len(got) != 0 {
		t.Errorf("targets: %+v %v", got, err)
	}
	if got, err := store.View(ctx, "lea"); err != nil || len(got) != 2 || !reflect.DeepEqual(got[0], notice) || !got[1].SameContent(rich) {
		t.Errorf("%+v %v", got, err)
	}
	var schema int
	if err := db.QueryRow("PRAGMA user_version").Scan(&schema); err != nil || schema != 1 {
		t.Errorf("schema %d %v", schema, err)
	}
}

func fillTelemetry(t *testing.T, path string) {
	t.Helper()
	store := openTelemetry(t, path)
	for _, one := range []struct {
		entry             server.StoredTelemetry
		document, history []byte
	}{{console, []byte(consoleDocument), []byte(consoleHistory)}, {notes, []byte(notesDocument), nil}} {
		one.entry.Seq = 0
		if _, err := store.Save(ctx, one.entry, one.document, one.history); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Drop(ctx, stopped, console.Consent); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
}

func checkTelemetry(t *testing.T, path string) {
	t.Helper()
	store := openTelemetry(t, path)
	if got, err := store.Entries(ctx, "lea"); err != nil || !reflect.DeepEqual(got, []server.StoredTelemetry{console, notes}) {
		t.Errorf("read again: %+v %v", got, err)
	}
	same := func(what string, got []byte, err error, want string) {
		t.Helper()
		var a, b any
		if err != nil || json.Unmarshal(got, &a) != nil || json.Unmarshal([]byte(want), &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: %s %v", what, got, err)
		}
	}
	got, err := store.Document(ctx, console.TelemetryKey)
	same("the document", got, err, consoleDocument)
	got, err = store.History(ctx, console.TelemetryKey)
	same("the history", got, err, consoleHistory)
	if got, err := store.History(ctx, notes.TelemetryKey); err != nil || got != nil {
		t.Errorf("no history: %s %v", got, err)
	}
	if ended, err := store.Ended(ctx, stopped); err != nil || ended != console.Consent {
		t.Errorf("ended: %q %v", ended, err)
	}
}

// What is erased leaves the file: its pages and its log. L-5.10-29
func TestTelemetryErasedLeavesTheFile(t *testing.T) {
	folder := t.TempDir()
	store := openTelemetry(t, filepath.Join(folder, "telemetry"))
	held := func(marker string) bool {
		t.Helper()
		found, err := filepath.Glob(filepath.Join(folder, "*"))
		if err != nil || len(found) == 0 {
			t.Fatal(found, err)
		}
		for _, path := range found {
			if raw, err := os.ReadFile(path); err != nil {
				t.Fatal(err)
			} else if bytes.Contains(raw, []byte(marker)) {
				return true
			}
		}
		return false
	}
	save := func(document string) {
		t.Helper()
		if _, err := store.Save(ctx, console, []byte(document), []byte(consoleHistory)); err != nil {
			t.Fatal(err)
		}
	}
	const long = 20000 // over several pages of the file
	save(`{"system":"` + strings.Repeat("marker-of-this-console ", long/20) + `"}`)
	if !held("marker-of-this-console") {
		t.Fatal("not kept")
	}
	save(`{"app":"another-marker"}`)
	if held("marker-of-this-console") || !held("another-marker") {
		t.Error("what a document replaced is still in the file")
	}
	if err := store.Drop(ctx, console.TelemetryKey, console.Consent); err != nil {
		t.Fatal(err)
	}
	if held("another-marker") || held("0100ABCD00010000") || !held(console.Consent) {
		t.Error("what was stopped is still in the file, or the agreement that ended is not")
	}
	if err := store.Forget(ctx, "lea"); err != nil || held(console.Consent) {
		t.Error("what an account stopped is still in the file", err)
	}
}

func TestWhatAFileKeepsSurvivesARestart(t *testing.T) {
	// a name that a URI would read otherwise
	name := "kept #1 100%41 é.sqlite3"
	if runtime.GOOS != "windows" {
		name = "kept? #1 100%41 é.sqlite3"
	}
	folder := t.TempDir()
	activity, messages := filepath.Join(folder, "activity "+name), filepath.Join(folder, "messages "+name)
	fillActivity(t, activity)
	checkActivity(t, activity)
	fillMessages(t, messages)
	checkMessages(t, messages)
	targets := filepath.Join(folder, "targets "+name)
	fillMessageTargets(t, targets)
	checkMessageTargets(t, targets)
	telemetry := filepath.Join(folder, "telemetry "+name)
	fillTelemetry(t, telemetry)
	checkTelemetry(t, telemetry)
	for _, path := range []string{activity, messages, telemetry} {
		if _, err := os.Stat(path); err != nil {
			t.Error(err)
		}
	}
}

// The Python library's stores read what these write, and these what the Python ones write.
func TestTheFilesOfThePythonStores(t *testing.T) {
	python := testutil.Python(t, "Python stores")
	fixture := filepath.Join(repository(), "typescript", "test", "fixtures", "sqlite_cross.py")
	run := func(action, kind, path string) string {
		t.Helper()
		args := []string{fixture, action, kind, path}
		if kind == "saves" || kind == "events" || kind == "groups" {
			args = []string{filepath.Join("testdata", kind+".py"), action, path}
		}
		cmd := exec.Command(python, args...)
		cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1")
		var said bytes.Buffer
		cmd.Stderr = &said
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", action, kind, err, said.String())
		}
		return string(out)
	}
	for kind, store := range map[string]struct {
		fill, check func(*testing.T, string)
		second      string // of what is there, the last
	}{
		"accounts":        {fillAccounts, checkAccounts, "for Noor"},
		"requests":        {fillRequests, checkRequests, "not this year"},
		"sync":            {fillSync, checkSync, `"rev": 2`},
		"saves":           {fillSaves, checkSaves, "2099-01-01T00:00:00Z"},
		"events":          {fillEvents, checkEvents, `"id": true`},
		"journal":         {fillJournal, checkJournal, "a2"},
		"activity":        {fillActivity, checkActivity, "a_2"},
		"messages":        {fillMessages, checkMessages, "m_2"},
		"rich-messages":   {fillRichMessages, checkRichMessages, "2026-11-07T11:32:00Z"},
		"message-targets": {fillMessageTargets, checkMessageTargets, "m_2"},
		"telemetry":       {fillTelemetry, checkTelemetry, notes.Homebrew},
		"offline":         {fillOffline, checkOffline, `"t2"`},
		"groups":          {fillGroups, checkGroups, "c2VhbGVkIDI="},
	} {
		t.Run(kind, func(t *testing.T) {
			folder := t.TempDir()
			theirs, ours := filepath.Join(folder, "python.sqlite3"), filepath.Join(folder, "go.sqlite3")
			run("write", kind, theirs)
			store.fill(t, ours)
			want := run("read", kind, theirs)
			if got := run("read", kind, ours); !sameJSON(t, withoutDrawn(t, got), withoutDrawn(t, want)) || !strings.Contains(got, store.second) {
				t.Errorf("Python reads of ours\n%s\nand of its own\n%s", got, want)
			}
			store.check(t, theirs)
		})
	}
	t.Run("rankings", func(t *testing.T) { crossRankings(t, python) })
}

// The rankings of a Python store, and the number of accounts that its users were told, are read here, and the other way
// round.
func crossRankings(t *testing.T, python string) {
	t.Helper()
	folder := t.TempDir()
	theirs, ours := filepath.Join(folder, "python.sqlite3"), filepath.Join(folder, "go.sqlite3")
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(python, append([]string{filepath.Join("testdata", "rankings.py")}, args...)...)
		cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1")
		var said bytes.Buffer
		cmd.Stderr = &said
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, said.String())
		}
		return string(out)
	}
	run("write", theirs, weekRankings)
	fillRankings(t, ours)
	for _, path := range []string{theirs, ours} {
		if got := run("read", path); !sameJSON(t, got, `{"accounts":[3],"uses":[["rankings"]],"rankings":`+weekRankings+`}`) {
			t.Errorf("Python reads %s of %s", got, path)
		}
		store := openTelemetry(t, path)
		entries, err1 := store.Entries(ctx, "")
		kept, err2 := store.Rankings(ctx)
		if err := errors.Join(err1, err2); err != nil || len(entries) != 1 || entries[0].RankingsAccounts != 3 || !sameJSON(t, string(kept), weekRankings) {
			t.Errorf("%s: %+v %s %v", path, entries, kept, err)
		}
	}
}

func fillRankings(t *testing.T, path string) {
	t.Helper()
	store := openTelemetry(t, path)
	entry := ranked
	entry.Seq = 0
	_, err := store.Save(ctx, entry, []byte(notesDocument), nil)
	if err := errors.Join(err, store.KeepRankings(ctx, []byte(weekRankings)), store.Close()); err != nil {
		t.Fatal(err)
	}
}

// A file made before the rankings gains their column and their table, once, and keeps the rest.
func TestAFileMadeBeforeTheRankingsGainsThem(t *testing.T) {
	path := filepath.Join(t.TempDir(), "telemetry")
	fillTelemetry(t, path)
	if _, err := raw(t, path).Exec("ALTER TABLE telemetry DROP COLUMN rankings_accounts; DROP TABLE telemetry_rankings"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		checkTelemetry(t, path)
		store := openTelemetry(t, path)
		if got, err := store.Rankings(ctx); err != nil || got != nil {
			t.Errorf("rankings from nowhere: %s %v", got, err)
		}
		if err := errors.Join(store.KeepRankings(ctx, []byte(weekRankings)), store.KeepRankings(ctx, nil), store.Close()); err != nil {
			t.Fatal(err)
		}
	}
}

// L-5.11: a file keeps why an access is suspended, and one made before the columns gains them.
func TestAFileKeepsSuspensions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "accounts")
	why := &server.Suspension{Reason: "Plus tard.", Language: "fr", Until: time.Date(2999, 1, 1, 0, 0, 0, 0, time.UTC), NoMessages: true}
	key := []byte(strings.Repeat("k", 32))
	reopen := func() *sqlitestore.Accounts {
		t.Helper()
		store, err := sqlitestore.OpenAccounts(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	store := reopen()
	if err := store.CreateUser(ctx, server.User{Name: "lea", Scopes: []string{"library"}, State: "frozen", Suspension: why}); err != nil {
		t.Fatal(err)
	}
	_, device, err := store.Issue(ctx, "lea", "console", []string{"library"}, server.IssueOptions{Key: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SuspendDevice(ctx, device.ID, why); err != nil {
		t.Fatal(err)
	}
	device.Suspended, device.Suspension = true, why
	if err := errors.Join(store.Hold(ctx, *device), store.Close()); err != nil {
		t.Fatal(err)
	}
	var user, held, until string
	db := raw(t, path)
	if err := db.QueryRow("SELECT (SELECT suspension FROM users), (SELECT suspension FROM devices), (SELECT until FROM holds)").
		Scan(&user, &held, &until); err != nil {
		t.Fatal(err)
	}
	want := `{"reason":"Plus tard.","language":"fr","until":"2999-01-01T00:00:00Z","messages":false}`
	if !sameJSON(t, user, want) || !sameJSON(t, held, want) || until != "2999-01-01T00:00:00Z" {
		t.Errorf("as kept: %s, %s, %s", user, held, until)
	}
	store = reopen()
	got, err1 := store.User(ctx, "lea")
	devices, err2 := store.Devices(ctx, "lea")
	holds, err3 := store.Holds(ctx)
	suspended, err4 := store.KeySuspended(ctx, key)
	if err := errors.Join(err1, err2, err3, err4); err != nil || !reflect.DeepEqual(got.Suspension, why) || !reflect.DeepEqual(devices[0].Suspension, why) ||
		!holds[0].Until.Equal(why.Until) || !suspended {
		t.Errorf("reopened: %+v %+v %+v %v %v", got, devices, holds, suspended, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	// as made before § 5.11
	if _, err := db.Exec("ALTER TABLE users DROP COLUMN suspension; ALTER TABLE devices DROP COLUMN suspension; ALTER TABLE holds DROP COLUMN until"); err != nil {
		t.Fatal(err)
	}
	store = reopen()
	got, err1 = store.User(ctx, "lea")
	holds, err2 = store.Holds(ctx)
	suspended, err3 = store.KeySuspended(ctx, key)
	if err := errors.Join(err1, err2, err3); err != nil || got.State != "frozen" || got.Suspension != nil || !holds[0].Until.IsZero() || !suspended {
		t.Errorf("gained: %+v %+v %v %v", got, holds, suspended, err)
	}
	if done, err := store.SetSuspension(ctx, "lea", why); !done || err != nil {
		t.Error(done, err)
	}
}

// sameJSON is whether both are the same JSON, whatever the order of their fields.
func sameJSON(t *testing.T, a, b string) bool {
	t.Helper()
	var x, y any
	if err := errors.Join(json.Unmarshal([]byte(a), &x), json.Unmarshal([]byte(b), &y)); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}

// The layout is the Python stores' (and so the TypeScript and Rust ones', which have the same test), as read from
// their source.
func TestTheLayoutOfThePythonStores(t *testing.T) {
	layout := func(path, tables string) (out []string) {
		t.Helper()
		db := raw(t, path)
		if _, err := db.Exec(tables); err != nil {
			t.Fatal(err)
		}
		rows, err := db.Query("SELECT name || ': ' || sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var one string
			if err := rows.Scan(&one); err != nil {
				t.Fatal(err)
			}
			out = append(out, one)
		}
		return out
	}
	for what, open := range stores {
		file := "sqlite_" + what + ".py"
		if what == "offline" {
			file = "offline.py"
		}
		source, err := os.ReadFile(filepath.Join(repository(), "python", "src", "lantern", "server", file))
		if err != nil {
			t.Skip("the Python library is not there:", err)
		}
		text := strings.ReplaceAll(string(source), "\r\n", "\n")
		_, after, _ := strings.Cut(text, `_TABLES = """`)
		tables, _, found := strings.Cut(after, `"""`)
		if !found || !strings.Contains(text, fmt.Sprintf("\nSCHEMA = %d\n", schemaOf(what))) {
			t.Fatalf("%s: the Python store is not as expected", what)
		}
		if _, after, more := strings.Cut(text, "\n_RANKINGS = (\n"); more {
			statements, _, _ := strings.Cut(after, "\n)\n")
			for _, line := range strings.Split(statements, "\n") {
				tables += ";" + strings.Trim(strings.TrimSpace(line), `",`)
			}
		}
		for _, later := range []string{`_ADDED = """`, `_TARGETS = """`, `_HOLDS = """`} {
			if _, after, more := strings.Cut(text, later); more {
				added, _, _ := strings.Cut(after, `"""`)
				tables += ";" + added
			}
		}
		path := filepath.Join(t.TempDir(), what)
		if err := open(path); err != nil {
			t.Fatal(err)
		}
		theirPath := path + "-python"
		layout(theirPath, tables)
		if _, after, more := strings.Cut(text, "\n_LATER = ("); more { // columns added at an open, when not there
			line, _, _ := strings.Cut(after, "\n")
			for _, column := range regexp.MustCompile(`\("(\w+)", "(\w+)"\)`).FindAllStringSubmatch(line, -1) {
				db := raw(t, theirPath)
				var n int
				if err := db.QueryRow("SELECT count(*) FROM pragma_table_info(?) WHERE name = ?", column[1], column[2]).Scan(&n); err != nil {
					t.Fatal(err)
				}
				if n == 0 {
					if _, err := db.Exec("ALTER TABLE " + column[1] + " ADD COLUMN " + column[2] + " TEXT"); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		if ours, theirs := layout(path, ""), layout(theirPath, ""); !slices.Equal(ours, theirs) {
			t.Errorf("%s:\n%s\nnot\n%s", what, strings.Join(ours, "\n"), strings.Join(theirs, "\n"))
		}
	}
}

func repository() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..")
}

// raw is the file as SQLite has it.
func raw(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestAFileOfANewerVersionIsLeftAlone(t *testing.T) {
	for what, open := range stores {
		path := filepath.Join(t.TempDir(), what)
		db := raw(t, path)
		if _, err := db.Exec("CREATE TABLE later (x); PRAGMA user_version = 99"); err != nil {
			t.Fatal(err)
		}
		db.Close()
		before, _ := os.ReadFile(path)
		var newer *sqlitestore.SchemaError
		if err := open(path); !errors.As(err, &newer) || *newer != (sqlitestore.SchemaError{What: what, Found: 99, Known: schemaOf(what)}) ||
			!strings.Contains(err.Error(), "schema 99") {
			t.Errorf("%s: %v", what, err)
		}
		if after, _ := os.ReadFile(path); len(before) == 0 || !bytes.Equal(before, after) {
			t.Errorf("%s: the file changed", what)
		}
	}
}

func TestAFileIsItsOwnersAndNeverALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("modes and links are not Windows's")
	}
	for what, open := range stores {
		folder := t.TempDir()
		path, link, target := filepath.Join(folder, "store"), filepath.Join(folder, "link"), filepath.Join(folder, "target")
		if err := open(path); err != nil {
			t.Fatal(err)
		}
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", what, st.Mode(), err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := open(link); err == nil || !strings.Contains(err.Error(), "is a link") {
			t.Errorf("%s: a link: %v", what, err)
		}
		if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: what the link points to was made: %v", what, err)
		}
	}
}

func TestAFileThatCannotBeRead(t *testing.T) {
	folder := t.TempDir()
	other := filepath.Join(folder, "other")
	if err := os.WriteFile(other, []byte("not a database, whatever its name says"), 0o600); err != nil {
		t.Fatal(err)
	}
	for what, open := range stores {
		for _, path := range []string{filepath.Join(folder, "nowhere", "store"), folder, other} {
			if open(path) == nil {
				t.Errorf("%s: %s was opened", what, path)
			}
		}
	}
	path := filepath.Join(folder, "messages")
	fillMessages(t, path)
	if _, err := raw(t, path).Exec("UPDATE messages SET created = 'yesterday'"); err != nil {
		t.Fatal(err)
	}
	if found, err := openMessages(t, path).Every(ctx, ""); err == nil {
		t.Errorf("a time that is none: %+v", found)
	}
}

func TestSeveralOpeningsOfAFileShareIt(t *testing.T) {
	const openings, each = 8, 20
	path := filepath.Join(t.TempDir(), "activity")
	var wg sync.WaitGroup
	for n := range openings {
		wg.Go(func() {
			store, err := sqlitestore.OpenActivity(path)
			if err != nil {
				t.Error(err)
				return
			}
			defer store.Close()
			for i := range each {
				if _, err := store.Add(ctx, server.StoredActivity{ID: fmt.Sprint(n, i), User: "lea", Kind: "save", Time: at}, at); err != nil {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if items, err := openActivity(t, path).Activity(ctx, "lea", time.Time{}); err != nil || len(items) != openings*each {
		t.Errorf("%d items %v", len(items), err)
	}
}

// openEnv names, for a process that TestSeveralProcessesMakeOneFile starts, the folder it opens files in.
const openEnv = "LANTERN_TEST_STORES"

// rounds is how many new files the processes make together.
const rounds = 10

// The same between processes, all making a new file at the same moment.
func TestSeveralProcessesMakeOneFile(t *testing.T) {
	if folder := os.Getenv(openEnv); folder != "" {
		openTogether(t, folder)
		return
	}
	const processes = 4
	folder := t.TempDir()
	var wg sync.WaitGroup
	for n := range processes {
		wg.Go(func() {
			cmd := exec.Command(os.Args[0], "-test.run=^TestSeveralProcessesMakeOneFile$", "-test.count=1")
			cmd.Env = append(os.Environ(), openEnv+"="+folder)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("process %d: %v\n%s", n, err, out)
			}
		})
	}
	wg.Wait()
	for round := range rounds {
		items, err := openActivity(t, filepath.Join(folder, fmt.Sprint(round))).Activity(ctx, "lea", time.Time{})
		if err != nil || len(items) != processes {
			t.Errorf("file %d: %d items %v", round, len(items), err)
		}
	}
}

// openTogether opens a new file every 50 ms of the clock, which every process reads alike, and keeps an item in it.
func openTogether(t *testing.T, folder string) {
	const step = 50 * time.Millisecond
	ready := filepath.Join(folder, "start")
	if f, err := os.OpenFile(ready, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err == nil {
		f.Close() // the first process says when all start
	}
	st, err := os.Stat(ready)
	if err != nil {
		t.Fatal(err)
	}
	start := st.ModTime().Add(time.Second)
	for round := range rounds {
		time.Sleep(time.Until(start.Add(time.Duration(round) * step)))
		store, err := sqlitestore.OpenActivity(filepath.Join(folder, fmt.Sprint(round)))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Add(ctx, server.StoredActivity{ID: fmt.Sprint(os.Getpid()), User: "lea", Kind: "save", Time: at}, at); err != nil {
			t.Fatal(err)
		}
		store.Close()
	}
}

// What a device did is kept even when it hung up before the answer.
func TestARequestThatEndedCutsNothingShort(t *testing.T) {
	ended, end := context.WithCancel(ctx)
	end()
	store := openActivity(t, filepath.Join(t.TempDir(), "activity"))
	if kept, err := store.Add(ended, deeds[0], time.Time{}); err != nil || !kept {
		t.Error(kept, err)
	}
	if items, err := store.Activity(ended, "lea", time.Time{}); err != nil || len(items) != 1 {
		t.Error(items, err)
	}
}
