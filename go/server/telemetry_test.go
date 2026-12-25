// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/storetest"
	"github.com/boreale-labs/lantern-sdk/go/server"
	"github.com/boreale-labs/lantern-sdk/go/server/sqlitestore"
)

// Telemetry (SPEC.md § 5.10): the server's rules, on both stores, and the client against it.

const (
	theShelf, theNotes              = "org.example.exampleshelf", "org.example.frostline-notes"
	theConsole, theOther            = "k7Xc2Rj9TqLw4VbZs81NfA", "Hq3mUe5YpB0dWt6KoGx9Cr"
	firstAgreement, secondOne       = "Zk3vQ0s1T9bXhR7mWc2LpA", "b8NwYf6JrD1uEo5SaHi7Mg"
	oneEntry, otherEntry            = "/telemetry/" + theConsole + "/" + theShelf, "/telemetry/" + theOther + "/" + theShelf
	notesEntry                      = "/telemetry/" + theConsole + "/" + theNotes
	played                          = "0100ABCD00010000"
	noLimit                   int64 = lantern.NoLimit
)

func TestTelemetryStoreContract(t *testing.T) { storetest.Telemetry(t, server.NewMemoryTelemetry()) }

// onBothStores runs a test over the telemetry in memory, then in a file.
func onBothStores(t *testing.T, test func(t *testing.T, store server.TelemetryStore)) {
	t.Run("memory", func(t *testing.T) { test(t, server.NewMemoryTelemetry()) })
	t.Run("sqlite", func(t *testing.T) {
		store, err := sqlitestore.OpenTelemetry(filepath.Join(t.TempDir(), "telemetry"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { store.Close() })
		test(t, store)
	})
}

// household is a desk with telemetry, on Monday 21 December 2026 (of 2026-W52): lea has a second device, and one without
// the scope account.
type household struct {
	*desk
	store   server.TelemetryStore
	records *server.TelemetryRecords
}

func newHousehold(t *testing.T, store server.TelemetryStore, settings server.TelemetrySettings) *household {
	t.Helper()
	d := &household{desk: newDesk(t, server.Options{Telemetry: store, TelemetrySettings: settings}), store: store}
	d.records = d.s.Telemetry()
	d.clk.advance(time.Date(2026, 12, 21, 9, 30, 12, 0, time.UTC).Sub(d.clk.now()))
	d.pair("et_lea2", "lea", everyday, server.IssueOptions{})
	d.pair("et_deck", "lea", []string{"library"}, server.IssueOptions{})
	return d
}

var allUses = server.TelemetrySettings{Uses: lantern.TelemetryUses}

// changedBy is the usual document with changes: a nil value takes a field out, except history_days.
func changedBy(changes map[string]any) map[string]any {
	out := map[string]any{
		"schema": 1, "consent": firstAgreement, "uses": []string{"view", "messages"}, "refused": []string{},
		"app":    map[string]any{"name": "ExampleShelf", "version": "2.7.0"},
		"system": map[string]any{"model": "switch-oled", "version": "23.0.1"},
		"apps":   []any{map[string]any{"title_id": played, "app_id": played, "type": "base", "version_code": 0}},
		"play": map[string]any{"first_week": "2026-W51", "last_week": "2026-W52", "partial": []string{"2026-W52"},
			"titles": []any{map[string]any{"title_id": played, "weeks": map[string]any{"2026-W51": 340, "2026-W52": 20}}}},
	}
	maps.Copy(out, changes)
	maps.DeleteFunc(out, func(k string, v any) bool { return v == nil && k != "history_days" })
	return out
}

// withHistory is changes, of a document whose user agreed to a history of a year.
func withHistory(changes map[string]any) map[string]any {
	out := map[string]any{"uses": []string{"view", "history"}, "history_days": 365}
	maps.Copy(out, changes)
	return changedBy(out)
}

func uses(names ...string) map[string]any { return map[string]any{"uses": names} }

// sent sends a document and gives its entry.
func (d *household) sent(token, path string, doc map[string]any, status int) lantern.TelemetryEntry {
	d.t.Helper()
	r := d.json(token, "PUT", path, doc)
	if r.StatusCode != status {
		d.t.Fatalf("PUT %s: %d, not %d: %s", path, r.StatusCode, status, r.body)
	}
	r.valid(d.t, "telemetry-entry")
	var e lantern.TelemetryEntry
	r.json(d.t, &e)
	return e
}

func (d *household) entry(path string) lantern.TelemetryEntry {
	d.t.Helper()
	r := d.as("et_lea", "GET", path, nil)
	if r.StatusCode != 200 {
		d.t.Fatalf("GET %s: %d %s", path, r.StatusCode, r.body)
	}
	var e lantern.TelemetryEntry
	r.json(d.t, &e)
	r.valid(d.t, "telemetry-entry") // one with no use left too (L-5.10-43)
	return e
}

func (d *household) list(token, query string) lantern.TelemetryEntries {
	d.t.Helper()
	r := d.as(token, "GET", "/telemetry"+query, nil)
	if r.StatusCode != 200 {
		d.t.Fatalf("GET /telemetry%s: %d %s", query, r.StatusCode, r.body)
	}
	r.valid(d.t, "telemetry-entries")
	var page lantern.TelemetryEntries
	r.json(d.t, &page)
	return page
}

func (d *household) erase(token, path string, status int) {
	d.t.Helper()
	if r := d.as(token, "DELETE", path, nil); r.StatusCode != status {
		d.t.Errorf("DELETE %s: %d, not %d: %s", path, r.StatusCode, status, r.body)
	}
}

func (d *household) hello(token string) lantern.Handshake {
	d.t.Helper()
	headers := []string{}
	if token != "" {
		headers = append(headers, "Authorization", "Bearer "+token)
	}
	r := d.do("GET", "/.well-known/lantern", nil, headers...)
	r.valid(d.t, "handshake")
	var h lantern.Handshake
	r.json(d.t, &h)
	return h
}

func (d *household) set(settings server.TelemetrySettings) {
	d.t.Helper()
	if err := d.records.SetSettings(context.Background(), settings); err != nil {
		d.t.Fatal(err)
	}
}

// kept are the store's own entries, whatever the rules say.
func (d *household) kept() []server.StoredTelemetry {
	d.t.Helper()
	entries, err := d.store.Entries(context.Background(), "")
	if err != nil {
		d.t.Fatal(err)
	}
	return entries
}

// everything is all that the store holds of the entries, as text.
func (d *household) everything() string {
	d.t.Helper()
	var out strings.Builder
	for _, e := range d.kept() {
		document, err1 := d.store.Document(context.Background(), e.TelemetryKey)
		history, err2 := d.store.History(context.Background(), e.TelemetryKey)
		if err := errors.Join(err1, err2); err != nil {
			d.t.Fatal(err)
		}
		fmt.Fprintf(&out, "%+v %s %s\n", e, document, history)
	}
	return out.String()
}

func (d *household) history(use string) *server.TelemetryHistory {
	d.t.Helper()
	h, err := d.records.History(context.Background(), keyOf(theConsole), use)
	if err != nil {
		d.t.Fatal(err)
	}
	return h
}

func (d *household) ended(console string) string {
	d.t.Helper()
	consent, err := d.store.Ended(context.Background(), keyOf(console))
	if err != nil {
		d.t.Fatal(err)
	}
	return consent
}

func keyOf(console string) server.TelemetryKey {
	return server.TelemetryKey{User: "lea", Console: console, Homebrew: theShelf}
}

// equal is whether two lists hold the same words, none and an empty one alike.
func (d *household) equal(what string, got []string, want ...string) {
	d.t.Helper()
	if !slices.Equal(got, want) {
		d.t.Errorf("%s: %q, not %q", what, got, want)
	}
}

// Off until its owner names a use: at 0, nothing said of it, and 404 on every route. L-5.10-1, L-5.10-3
func TestTelemetryIsOffUntilAUseIsNamed(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), server.TelemetrySettings{})
	said := d.hello("et_lea")
	if said.Features["telemetry"] != 0 || said.Telemetry != nil || said.Limits.TelemetrySize != nil || said.Limits.TelemetryDays != nil || said.Limits.TelemetryHistoryDays != nil {
		t.Errorf("said: %+v %+v", said.Telemetry, said.Limits)
	}
	d.as("et_lea", "GET", "/telemetry", nil).problem(t, 404, "not_found")
	d.json("et_lea", "PUT", oneEntry, changedBy(nil)).problem(t, 404, "not_found")
	d.erase("et_lea", "/telemetry", 404)
	if d := newDesk(t, server.Options{}); d.s.Telemetry() != nil {
		t.Error("telemetry without a store")
	}
}

// L-5.10-1, L-5.10-35
func TestTelemetryIsAnnounced(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), server.TelemetrySettings{Uses: []string{"history", "view"}, Sections: []string{"play", "system"}, Days: 90, HistoryDays: noLimit})
	said := d.hello("et_lea")
	d.equal("sections", said.Telemetry.Sections, "system", "play")
	d.equal("uses", said.Telemetry.Uses, "view", "history")
	if *said.Limits.TelemetrySize != 1<<20 || *said.Limits.TelemetryDays != 90 || said.Limits.TelemetryHistoryDays != nil {
		t.Errorf("limits: %+v", said.Limits)
	}
	d.set(server.TelemetrySettings{Uses: []string{"view", "history"}, HistoryDays: 7})
	if days := d.hello("et_lea").Limits.TelemetryHistoryDays; days == nil || *days != 7 {
		t.Errorf("history_days: %v", days)
	}
	d.set(server.TelemetrySettings{Uses: []string{"view"}})
	if days := d.hello("et_lea").Limits.TelemetryHistoryDays; days != nil {
		t.Errorf("the days of no history: %d", *days)
	}
	for _, token := range []string{"et_deck", ""} {
		if said := d.hello(token); said.Features["telemetry"] != 0 || said.Telemetry != nil {
			t.Errorf("%q is told of telemetry", token)
		}
	}
}

func TestTelemetrySettingsThatSayWhatTheyMayNot(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), allUses)
	before := d.records.Settings()
	for _, bad := range []server.TelemetrySettings{{Uses: []string{"history"}}, {Uses: []string{"view", "sale"}}, {Sections: []string{"serial"}},
		{Size: 1 << 15}, {Size: 4<<20 + 1}, {Days: 29}, {Days: 367}, {HistoryDays: -2}, {Entries: -1},
		{RankingsAccounts: -1}, {Rankings: []string{"most-hated"}}, {Uses: []string{"rankings"}, Sections: []string{"system", "homebrew"}}} {
		if err := d.records.SetSettings(context.Background(), bad); err == nil {
			t.Errorf("%+v taken", bad)
		}
		if _, err := server.New(server.NewMemoryLibrary("/api/lantern"), server.Options{UID: "3f8a5d3e-2c61-4b7a-9f0e-5d1c2b3a4e5f", Name: "x",
			Accounts: d.accounts, Telemetry: d.store, TelemetrySettings: bad}); err == nil {
			t.Errorf("%+v starts a server", bad)
		}
	}
	if !reflect.DeepEqual(d.records.Settings(), before) {
		t.Error("the settings changed")
	}
	for what, opts := range map[string]server.Options{
		"needs Options.Accounts":  {Telemetry: d.store},
		"needs Options.Telemetry": {Accounts: d.accounts, TelemetrySettings: allUses},
	} {
		opts.UID, opts.Name = "3f8a5d3e-2c61-4b7a-9f0e-5d1c2b3a4e5f", "x"
		if _, err := server.New(server.NewMemoryLibrary("/api/lantern"), opts); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// L-5.10-25
func TestTelemetryIsTheAccountsOwn(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.as("et_deck", "GET", "/telemetry", nil).problem(t, 403, "forbidden")
		d.get("/telemetry").problem(t, 401, "unauthorized")
		var me lantern.AccountDetails
		if d.as("et_lea", "GET", "/account", nil).json(t, &me); me.Totals.Telemetry == nil || *me.Totals.Telemetry != 1 {
			t.Errorf("totals: %+v", me.Totals)
		}
		if n := len(d.list("et_noa", "").Items); n != 0 {
			t.Errorf("noa lists %d", n)
		}
		d.as("et_noa", "GET", oneEntry, nil).problem(t, 404, "not_found")
		d.erase("et_noa", oneEntry+"/view", 404)
		d.erase("et_noa", oneEntry, 204)
		d.erase("et_noa", "/telemetry", 204)
		if n := len(d.list("et_lea2", "").Items); n != 1 {
			t.Errorf("lea's other device lists %d", n)
		}
	})
}

// Whole, in place of the last, dated to the minute, without what is not defined. L-5.10-16, L-5.10-21, L-5.10-22
func TestTelemetryIsKeptWithoutWhatIsNotDefined(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: []string{"view"}})
		got := d.sent("et_lea", oneEntry, changedBy(map[string]any{"serial": "fictional", "system": map[string]any{"model": "switch-oled", "serial": "fictional"}}), 201)
		d.equal("uses", got.Uses, "view")
		d.equal("sections", got.Sections, "system", "apps", "play")
		if got.Received != "2026-12-21T09:30:00Z" || got.Device != "lea's console" || got.DeviceID != d.ids["et_lea"] || got.Platform != "switch" {
			t.Errorf("%+v", got)
		}
		if strings.Contains(d.everything(), "fictional") {
			t.Error("a field that is not defined is kept")
		}
		entry := d.entry(oneEntry)
		kept := entry.Telemetry
		if entry.Telemetry = nil; !reflect.DeepEqual(entry, got) {
			t.Errorf("read: %+v, answered: %+v", entry, got)
		}
		d.equal("the document's uses", kept.Uses, "view")
		if p := lantern.MinutesPlayed(kept, played, "2026-W52"); p != (lantern.Played{Minutes: 20, Known: true}) {
			t.Errorf("play: %+v", p)
		}
		kept.Schema, kept.Extra = nil, nil
		shown, _ := json.Marshal(map[string]any{"app": kept.App, "system": kept.System, "apps": kept.Apps, "play": kept.Play})
		if got.Size != int64(len(shown)) {
			t.Errorf("size %d, not %d", got.Size, len(shown))
		}
		d.equal("then", d.sent("et_lea", oneEntry, changedBy(map[string]any{"play": nil, "apps": []any{}}), 200).Sections, "system", "apps")
		if apps := d.entry(oneEntry).Telemetry.Apps; apps == nil || len(apps) != 0 {
			t.Errorf("no app is not the same as not known: %v", apps)
		}
		if n := len(d.list("et_lea", "").Items); n != 1 {
			t.Errorf("%d entries", n)
		}
	})
}

// One for each console and app, the last received first, no more than the server's own bound, and none dropped for it.
func TestTelemetryEntries(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: lantern.TelemetryUses, Entries: 3})
		for _, path := range []string{oneEntry, otherEntry, notesEntry} {
			d.sent("et_lea", path, changedBy(nil), 201)
		}
		d.sent("et_lea", oneEntry, changedBy(nil), 200)
		var order []string
		for _, e := range d.list("et_lea", "").Items {
			order = append(order, e.Console+"/"+e.Homebrew)
		}
		d.equal("order", order, theConsole+"/"+theShelf, theConsole+"/"+theNotes, theOther+"/"+theShelf)
		page := d.list("et_lea", "?page_size=2")
		if *page.Total != 3 || len(page.Items) != 2 || page.Next == nil {
			t.Fatalf("%+v", page)
		}
		if rest := d.list("et_lea", "?page_size=2&cursor="+*page.Next); len(rest.Items) != 1 || rest.Next != nil {
			t.Errorf("%+v", rest)
		}
		d.json("et_lea", "PUT", "/telemetry/"+theOther+"/"+theNotes, changedBy(nil)).problem(t, 413, "too_large")
		d.sent("et_lea", oneEntry, changedBy(nil), 200)
		d.erase("et_lea", "/telemetry", 204)
		if n := len(d.list("et_lea", "").Items); n != 0 {
			t.Errorf("%d left", n)
		}
	})
}

// L-5.10-15, L-5.10-20, L-5.10-23
func TestTelemetryNotTakenChangesNothing(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: []string{"view", "history"}, Size: 1 << 16})
		d.sent("et_lea", oneEntry, changedBy(uses("view")), 201)
		before := d.everything()
		many := make([]any, 400)
		for i := range many {
			many[i] = map[string]any{"name": strings.Repeat("x", 200)}
		}
		for _, c := range []struct {
			path   string
			doc    map[string]any
			status int
			code   string
		}{
			{"/telemetry/short/" + theShelf, changedBy(nil), 400, "bad_request"},
			{"/telemetry/" + theConsole + "/frostline", changedBy(nil), 400, "bad_request"},
			{oneEntry, changedBy(map[string]any{"consent": "short"}), 400, "bad_request"},
			{oneEntry, changedBy(uses("view", "history")), 400, "bad_request"},
			{oneEntry, changedBy(uses("messages")), 403, "forbidden"},
			{oneEntry, changedBy(map[string]any{"homebrew": many}), 413, "too_large"},
			{oneEntry, changedBy(map[string]any{"schema": 2}), 422, "unsupported_schema"},
		} {
			d.json("et_lea", "PUT", c.path, c.doc).problem(t, c.status, c.code)
		}
		body, _ := json.Marshal(changedBy(nil))
		d.do("PUT", "/api/lantern/v1"+oneEntry, body, "Authorization", "Bearer et_lea", "Content-Type", "application/json").problem(t, 400, "bad_request") // no platform
		if d.everything() != before {
			t.Error("what was kept changed")
		}
		if r := d.json("et_lea", "PUT", oneEntry, changedBy(map[string]any{"system": map[string]any{"version": "Mira\u0007"}})); strings.Contains(string(r.body), "Mira") {
			t.Errorf("a refusal says back what it was sent: %s", r.body)
		}
	})
}

// A document beyond a request's usual 1 MiB, signed, where the server takes as much.
func TestTelemetryOfItsOwnSize(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), server.TelemetrySettings{Uses: []string{"view"}, Size: 2 << 20})
	key, err := lantern.GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	d.pair("et_key", "lea", everyday, server.IssueOptions{Key: key.Public()})
	send := func(items int) response {
		many := make([]any, items)
		for i := range many {
			many[i] = map[string]any{"name": strings.Repeat("x", 500)}
		}
		body, _ := json.Marshal(changedBy(map[string]any{"homebrew": many}))
		return d.signed(key, "et_key", "PUT", "/api/lantern/v1"+oneEntry+"?platform=switch", body, 0, fmt.Sprintf("a-nonce-of-%011d-items", items))
	}
	if r := send(3000); r.StatusCode != 201 {
		t.Errorf("1.5 MiB: %d %s", r.StatusCode, r.body)
	}
	send(4500).problem(t, 413, "too_large")
}

// L-5.10-26
func TestTelemetryWithinARatingCap(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, allUses)
		var apps, titles []any
		for _, id := range []string{lumen, nowhere} {
			apps = append(apps, map[string]any{"title_id": id, "app_id": id, "type": "base", "version_code": 0})
			titles = append(titles, map[string]any{"title_id": id, "weeks": map[string]any{}})
		}
		d.sent("et_lea", oneEntry, changedBy(map[string]any{"apps": apps, "play": map[string]any{"first_week": "2026-W52", "last_week": "2026-W52", "titles": titles}}), 201)
		d.pair("et_kid", "lea", everyday, server.IssueOptions{RatingCap: &lantern.RatingCap{Age: ptr(int64(3))}})
		for token, want := range map[string][]string{"et_lea": {lumen, nowhere}, "et_kid": {nowhere}} {
			var e lantern.TelemetryEntry
			d.as(token, "GET", oneEntry, nil).json(t, &e)
			var installed, minutes []string
			for _, a := range e.Telemetry.Apps {
				installed = append(installed, a.TitleID)
			}
			for _, a := range e.Telemetry.Play.Titles {
				minutes = append(minutes, a.TitleID)
			}
			d.equal(token+", apps", installed, want...)
			d.equal(token+", play", minutes, want...)
		}
	})
}

// At once, and for as long as the agreement is the same. L-5.10-28, L-5.10-30
func TestTelemetryAChoiceStopped(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		for _, choice := range []string{"/messages", "/play", "/play"} {
			d.erase("et_lea", oneEntry+choice, 204)
		}
		if strings.Contains(d.everything(), "2026-W51") {
			t.Error("the minutes are still kept")
		}
		for range 2 {
			e := d.entry(oneEntry)
			d.equal("uses", e.Uses, "view")
			d.equal("sections", e.Sections, "system", "apps")
			d.equal("stopped", e.Stopped, "messages", "play")
			d.sent("et_lea", oneEntry, changedBy(nil), 200)
		}
		e := d.sent("et_lea", oneEntry, changedBy(map[string]any{"consent": secondOne}), 200)
		d.equal("stopped, a new agreement", e.Stopped)
		d.equal("uses, a new agreement", e.Uses, "view", "messages")
		d.erase("et_lea", oneEntry+"/unknown_choice", 404)
		d.erase("et_lea", otherEntry+"/view", 404)
	})
}

// L-5.10-29, L-5.10-31
func TestTelemetryTheLastUseStoppedIsAllOfIt(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(uses("view", "downloads")), 201)
		d.erase("et_lea", oneEntry+"/view", 204)
		if len(d.kept()) != 0 {
			t.Error("still kept")
		}
		d.json("et_lea", "PUT", oneEntry, changedBy(nil)).problem(t, 410, "gone")
		second := changedBy(map[string]any{"consent": secondOne})
		d.sent("et_lea", oneEntry, second, 201)
		d.erase("et_lea", oneEntry, 204)
		d.erase("et_lea", oneEntry, 204)
		d.json("et_lea", "PUT", oneEntry, second).problem(t, 410, "gone")
	})
}

// Signed out, or revoked whichever way; another device's stays. L-5.10-33
func TestTelemetryGoesWithItsDevice(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		ctx := context.Background()
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.sent("et_lea2", otherEntry, changedBy(nil), 201)
		d.erase("et_lea", "/account/devices/current", 204)
		if kept := d.kept(); len(kept) != 1 || kept[0].Console != theOther {
			t.Errorf("before anything is read: %+v", kept)
		}
		d.json("et_lea2", "PUT", oneEntry, changedBy(nil)).problem(t, 410, "gone")
		if _, err := d.accounts.Revoke(ctx, d.ids["et_lea2"]); err != nil { // not through the server
			t.Fatal(err)
		}
		if err := d.records.Sweep(ctx); err != nil || len(d.kept()) != 0 || d.ended(theOther) != firstAgreement {
			t.Errorf("swept: %+v %v", d.kept(), err)
		}
	})
}

// Even what it stopped goes with an account. L-5.10-33
func TestTelemetryGoesWithItsAccount(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		ctx := context.Background()
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.sent("et_lea", otherEntry, changedBy(nil), 201)
		d.erase("et_lea", otherEntry, 204)
		d.erase("et_ada", "/admin/users/lea?confirm=lea", 204)
		if len(d.kept()) != 0 || d.ended(theOther) != "" || d.ended(theConsole) != "" {
			t.Errorf("left: %+v", d.kept())
		}
		if err := d.accounts.CreateUser(ctx, server.User{Name: "lea", Scopes: everyday}); err != nil {
			t.Fatal(err)
		}
		d.pair("et_again", "lea", everyday, server.IssueOptions{})
		d.sent("et_again", oneEntry, changedBy(nil), 201)
		if _, err := d.accounts.DeleteUser(ctx, "lea"); err != nil { // not through the server
			t.Fatal(err)
		}
		if err := d.records.Sweep(ctx); err != nil || len(d.kept()) != 0 || d.ended(theConsole) != "" {
			t.Errorf("swept: %+v %v", d.kept(), err)
		}
	})
}

// No use left: 403 for a document, and what is kept is read and erased by its user; then 0. L-5.10-5
func TestTelemetryTurnedOffIsStillErased(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		d.set(server.TelemetrySettings{})
		if said := d.hello("et_lea"); said.Features["telemetry"] != 1 || len(said.Telemetry.Uses) != 0 {
			t.Errorf("said: %d %+v", said.Features["telemetry"], said.Telemetry)
		}
		d.equal("uses", d.entry(oneEntry).Uses)
		if found, err := d.records.Entries(context.Background(), "", "view"); err != nil || len(found) != 0 {
			t.Errorf("for view: %+v %v", found, err)
		}
		d.json("et_lea", "PUT", oneEntry, changedBy(nil)).problem(t, 403, "forbidden")
		d.erase("et_lea", oneEntry+"/play", 204)
		d.equal("sections", d.entry(oneEntry).Sections, "system", "apps")
		d.erase("et_lea", "/telemetry", 204)
		if d.hello("et_lea").Features["telemetry"] != 0 {
			t.Error("still offered with nothing kept")
		}
		d.as("et_lea", "GET", "/telemetry", nil).problem(t, 404, "not_found")
	})
}

// What was stopped is not forgotten with what is no longer offered. L-5.10-42, L-5.10-30
func TestTelemetryNoLongerOfferedIsErased(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(map[string]any{"uses": []string{"view", "messages", "history"}, "history_days": nil}), 201)
		d.erase("et_lea", oneEntry+"/messages", 204)
		d.set(server.TelemetrySettings{Sections: []string{"system", "apps"}, Uses: []string{"view", "history"}})
		d.equal("sections", d.kept()[0].Sections, "system", "apps")
		if strings.Contains(d.everything(), "2026-W51") {
			t.Error("the minutes are still kept, in the document or in the history")
		}
		d.set(server.TelemetrySettings{Uses: []string{"view"}})
		if raw, err := store.History(context.Background(), keyOf(theConsole)); raw != nil || err != nil {
			t.Errorf("the history: %s %v", raw, err)
		}
		d.set(server.TelemetrySettings{Uses: []string{"messages"}})
		e := d.entry(oneEntry)
		d.equal("uses", e.Uses)
		d.equal("sections", e.Sections)
		if strings.Contains(d.everything(), "switch-oled") {
			t.Error("a section that no use reads is kept")
		}
		d.json("et_lea", "PUT", oneEntry, changedBy(nil)).problem(t, 403, "forbidden") // messages is stopped, for the same agreement

		// A server that starts with other settings than the last time.
		d.set(server.TelemetrySettings{Uses: []string{"view", "history"}})
		d.sent("et_lea", oneEntry, withHistory(nil), 200)
		again, err := server.New(server.NewMemoryLibrary("/api/lantern"), server.Options{UID: "3f8a5d3e-2c61-4b7a-9f0e-5d1c2b3a4e5f", Name: "x", Accounts: d.accounts,
			Now: d.clk.now, Telemetry: store, TelemetrySettings: server.TelemetrySettings{Sections: []string{"system"}, Uses: []string{"view", "history"}}})
		if err != nil {
			t.Fatal(err)
		}
		held, err := again.Telemetry().History(context.Background(), keyOf(theConsole), "")
		if err != nil || held == nil || len(held.Play) != 0 {
			t.Fatalf("%+v %v", held, err)
		}
		parts := map[string]bool{}
		for _, c := range held.Changes {
			parts[c.Part] = true
		}
		if !maps.Equal(parts, map[string]bool{"app": true, "system": true}) {
			t.Errorf("the history holds %v", parts)
		}
	})
}

// changes are a history's of a day, as text.
func changesOf(t *testing.T, h *server.TelemetryHistory, day string) string {
	t.Helper()
	found := []server.TelemetryChange{}
	if h != nil {
		for _, c := range h.Changes {
			if c.Day == day {
				found = append(found, c)
			}
		}
	}
	raw, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// L-5.10-64: from one document to the next, it would tell the days of its downloads.
func TestTelemetryNoHistoryHoldsWhatSlowsAConsole(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: lantern.TelemetryUses, HistoryDays: noLimit})
		slowed := func(downloads int) map[string]any {
			return withHistory(map[string]any{"transfers": map[string]any{"first_week": "2026-W49", "last_week": "2026-W52", "groups": []any{
				map[string]any{"link": "wifi", "bars": 1, "downloads": downloads, "rate": 9_400_000, "slowed_by": map[string]any{"network": 2}}}}})
		}
		d.sent("et_lea", oneEntry, slowed(3), 201)
		d.clk.advance(24 * time.Hour)
		d.sent("et_lea", oneEntry, slowed(4), 200)
		if kept := d.entry(oneEntry).Telemetry.Transfers; kept == nil || len(kept.Groups) != 1 || kept.Groups[0].Downloads != 4 || *kept.Groups[0].Bars != 1 {
			t.Errorf("%+v", kept)
		}
		if raw, err := store.History(context.Background(), keyOf(theConsole)); err != nil || strings.Contains(string(raw), "9400000") || strings.Contains(string(raw), "transfers") {
			t.Errorf("%s %v", raw, err)
		}
	})
}

// What changed, by the day it came, and whole weeks of play. L-5.10-36, L-5.10-37, L-5.10-38, L-5.10-39
func TestTelemetryHistory(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: lantern.TelemetryUses, HistoryDays: noLimit})
		e := d.sent("et_lea", oneEntry, withHistory(nil), 201)
		if e.History == nil || e.History.Since != "2026-12-21" || *e.History.Days != 365 || *d.entry(oneEntry).Telemetry.HistoryDays != 365 {
			t.Errorf("%+v", e.History)
		}
		d.clk.advance(24 * time.Hour)
		d.sent("et_lea", oneEntry, withHistory(map[string]any{"system": map[string]any{"model": "switch-oled", "version": "23.1.0"}, "apps": []any{}}), 200)
		held := d.history("view")
		if got, want := changesOf(t, held, "2026-12-22"), `[{"day":"2026-12-22","part":"system","before":{"model":"switch-oled","version":"23.0.1"},"after":{"model":"switch-oled","version":"23.1.0"}},`+
			`{"day":"2026-12-22","part":"apps","before":{"app_id":"0100ABCD00010000","title_id":"0100ABCD00010000","type":"base","version_code":0}}]`; got != want {
			t.Errorf("%s\nnot\n%s", got, want)
		}
		if !reflect.DeepEqual(held.Play, map[string]map[string]int64{"2026-W51": {played: 340}}) {
			t.Errorf("play: %v", held.Play)
		}
		if d.history("statistics") != nil {
			t.Error("read for a use that is not in effect")
		}
		if raw, _ := store.History(context.Background(), keyOf(theConsole)); int64(len(raw)) != d.kept()[0].HistorySize {
			t.Errorf("a history of %d bytes is said to be %d", len(raw), d.kept()[0].HistorySize)
		}
		unread := withHistory(map[string]any{"system": nil, "apps": []any{}})
		d.sent("et_lea", oneEntry, unread, 200)
		d.sent("et_lea", oneEntry, unread, 200)
		if got := changesOf(t, d.history(""), "2026-12-22"); strings.Count(got, `{"day":"2026-12-22","part":"system","known":false}`) != 1 {
			t.Errorf("not known any more, once: %s", got)
		}
		d.erase("et_lea", oneEntry+"/play", 204)
		if held := d.history(""); held == nil || len(held.Play) != 0 {
			t.Errorf("play, stopped: %+v", held)
		}
		d.sent("et_lea", oneEntry, withHistory(map[string]any{"refused": []string{"apps"}, "apps": nil}), 200)
		if strings.Contains(d.everything(), `"part":"apps"`) {
			t.Error("refused, a section goes from the history too")
		}
		d.clk.advance(24 * time.Hour)
		if e := d.sent("et_lea", oneEntry, changedBy(uses("view")), 200); e.History != nil || strings.Contains(d.everything(), "before") {
			t.Errorf("a document without a history: %+v", e.History)
		}
		if e := d.sent("et_lea", oneEntry, withHistory(nil), 200); e.History.Since != "2026-12-23" {
			t.Errorf("since %s", e.History.Since)
		}
	})
}

// A console silent for too long goes, unless its history has no limit on both sides. L-5.10-34, L-5.10-36
func TestTelemetryTooOld(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: lantern.TelemetryUses, Days: 30, HistoryDays: noLimit})
		d.sent("et_lea", oneEntry, changedBy(nil), 201)
		if e := d.sent("et_lea", otherEntry, withHistory(map[string]any{"history_days": nil}), 201); e.History.Days != nil {
			t.Errorf("no limit is %d days", *e.History.Days)
		}
		if kept := d.entry(otherEntry).Telemetry; kept.HistoryDays != nil || !kept.Nulls["history_days"] {
			t.Error("the document does not say that there is no limit")
		}
		d.clk.advance(29 * 24 * time.Hour)
		if n := len(d.list("et_lea", "").Items); n != 2 {
			t.Errorf("%d after 29 days", n)
		}
		d.clk.advance(2 * 24 * time.Hour)
		if found := d.list("et_lea", "").Items; len(found) != 1 || found[0].Console != theOther {
			t.Errorf("after 31 days: %+v", found)
		}
		if d.ended(theConsole) != "" {
			t.Error("nobody stopped it")
		}
		d.set(server.TelemetrySettings{Uses: lantern.TelemetryUses, Days: 30, HistoryDays: 10}) // the server's own goes down
		if len(d.kept()) != 0 {
			t.Errorf("kept: %+v", d.kept())
		}
	})
}

// L-5.10-36
func TestTelemetryHistoryIsCutToTheShorterOfBoth(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: lantern.TelemetryUses, HistoryDays: 100})
		is := func(e lantern.TelemetryEntry, since string, days int64) {
			t.Helper()
			if e.History == nil || e.History.Since != since || *e.History.Days != days {
				t.Errorf("%+v, not since %s for %d days", e.History, since, days)
			}
		}
		d.sent("et_lea", oneEntry, withHistory(nil), 201)
		d.clk.advance(20 * 24 * time.Hour)
		less := map[string]any{"apps": []any{}, "play": nil}
		d.sent("et_lea", oneEntry, withHistory(less), 200)
		is(d.entry(oneEntry), "2026-12-21", 100)
		d.set(server.TelemetrySettings{Uses: lantern.TelemetryUses, HistoryDays: 15})
		held := d.history("")
		if held == nil || len(held.Play) != 0 || len(held.Changes) != 1 || held.Changes[0].Day != "2027-01-10" {
			t.Errorf("%+v", held)
		}
		is(d.entry(oneEntry), "2026-12-26", 15)
		less["history_days"] = 5
		is(d.sent("et_lea", oneEntry, withHistory(less), 200), "2027-01-05", 5)
	})
}

// Only what is in effect for that use. L-5.10-22, L-5.10-27
func TestTelemetryReadByUse(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		ctx := context.Background()
		d := newHousehold(t, store, allUses)
		d.sent("et_lea", oneEntry, changedBy(uses("view", "downloads")), 201)
		d.sent("et_noa", otherEntry, changedBy(uses("statistics")), 201)
		for use, want := range map[string][]string{"": {"noa", "lea"}, "view": {"lea"}, "downloads": {"lea"}, "statistics": {"noa"}, "history": nil} {
			found, err := d.records.Entries(ctx, "", use)
			if err != nil {
				t.Fatal(err)
			}
			var users []string
			for _, e := range found {
				users = append(users, e.User)
			}
			d.equal("for "+use, users, want...)
		}
		if seen, err := d.records.Document(ctx, keyOf(theConsole), "view"); err != nil || seen == nil || *seen.System.Model != "switch-oled" {
			t.Errorf("for view: %+v %v", seen, err)
		}
		for key, use := range map[server.TelemetryKey]string{keyOf(theConsole): "statistics", keyOf(theOther): ""} {
			if seen, err := d.records.Document(ctx, key, use); err != nil || seen != nil {
				t.Errorf("%+v for %q: %+v %v", key, use, seen, err)
			}
		}
	})
}

// What a store that fails answers, and what still goes on: a device is revoked all the same.
func TestTelemetryOfAStoreThatFails(t *testing.T) {
	store, err := sqlitestore.OpenTelemetry(filepath.Join(t.TempDir(), "telemetry"))
	if err != nil {
		t.Fatal(err)
	}
	d := newHousehold(t, store, server.TelemetrySettings{})
	store.Close()
	ctx := context.Background()
	for _, r := range []response{d.as("et_lea", "GET", "/telemetry", nil), d.as("et_lea", "GET", oneEntry, nil), d.json("et_lea", "PUT", oneEntry, changedBy(nil)),
		d.as("et_lea", "DELETE", "/telemetry", nil), d.as("et_lea", "DELETE", oneEntry, nil), d.as("et_lea", "DELETE", oneEntry+"/view", nil), d.as("et_lea", "GET", "/account", nil)} {
		r.problem(t, 500, "internal")
	}
	if d.records.SetSettings(ctx, allUses) == nil || d.records.Sweep(ctx) == nil {
		t.Error("a failure is not said")
	}
	if done, err := d.s.RevokeDevice(ctx, d.ids["et_lea"]); !done || err == nil {
		t.Errorf("the device is revoked, and what it sent is not erased: %v %v", done, err)
	}
	d.as("et_lea", "GET", "/account", nil).problem(t, 401, "unauthorized")
}

// The client against the server, from the first question to the last erasure. L-5.10-12, L-5.10-24, L-5.10-32
func TestTelemetryClient(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		ctx := context.Background()
		d := newHousehold(t, store, allUses)
		c, err := client.New(d.ts.URL+"/", client.Options{Platform: "switch", Token: "et_lea"})
		if err != nil {
			t.Fatal(err)
		}
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		first, err := c.PlanTelemetry(ctx, lantern.TelemetryAgreement{})
		must(err)
		agreed, err := first.Answered(first.Ask.Sections, first.Ask.Uses)
		must(err)
		model := "switch-oled"
		content := lantern.TelemetryContent{System: &lantern.TelemetrySystem{Model: &model}, Apps: []lantern.TelemetryApp{},
			Play: &lantern.TelemetryPlay{FirstWeek: "2026-W51", LastWeek: "2026-W51", Titles: []lantern.TelemetryPlayTitles{{TitleID: played, Weeks: map[string]int64{"2026-W51": 340}}}}}
		made := func() *lantern.Telemetry {
			t.Helper()
			plan, err := c.PlanTelemetry(ctx, agreed)
			must(err)
			document, err := plan.Document(lantern.ClientApp{Name: "ExampleShelf", Version: "2.7.0"}, content)
			must(err)
			return document
		}
		entry, err := c.SendTelemetry(ctx, theConsole, theShelf, made(), agreed, "")
		must(err)
		d.equal("sections", entry.Sections, "system", "apps", "play")
		if entry.History == nil {
			t.Error("no history")
		}
		_, err = c.SendTelemetry(ctx, theOther, theShelf, made(), agreed, "ps5")
		must(err)
		var consoles []string
		for e, err := range c.Telemetry(ctx) {
			must(err)
			consoles = append(consoles, e.Console+" "+e.Platform)
		}
		d.equal("listed", consoles, theOther+" ps5", theConsole+" switch")
		page, err := c.TelemetryPage(ctx, 1, "")
		must(err)
		if len(page.Items) != 1 || *page.Total != 2 {
			t.Errorf("%+v", page)
		}
		kept, err := c.TelemetryEntry(ctx, theConsole, theShelf)
		must(err)
		if p := lantern.MinutesPlayed(kept.Telemetry, played, "2026-W51"); p != (lantern.Played{Minutes: 340, Known: true, Whole: true}) {
			t.Errorf("%+v", p)
		}
		must(c.StopTelemetry(ctx, theConsole, theShelf, "play"))
		kept, err = c.TelemetryEntry(ctx, theConsole, theShelf)
		must(err)
		agreed = agreed.Taking(kept)
		d.equal("agreed", agreed.Accepted.Sections, "system", "apps", "homebrew", "transfers")
		if document := made(); document.Play != nil || !slices.Equal(document.Refused, []string{"play"}) {
			t.Errorf("%+v", document)
		}
		_, err = c.SendTelemetry(ctx, theConsole, theShelf, made(), agreed, "")
		must(err)
		must(c.StopTelemetry(ctx, theConsole, theShelf, ""))
		if _, err := c.SendTelemetry(ctx, theConsole, theShelf, made(), agreed, ""); !errors.Is(err, lantern.ErrGone) {
			t.Errorf("after it was stopped: %v", err)
		}
		if _, err := c.TelemetryEntry(ctx, theConsole, theShelf); !errors.Is(err, lantern.ErrNotFound) {
			t.Errorf("read: %v", err)
		}
		if err := c.StopTelemetry(ctx, theConsole, theShelf, "view"); !errors.Is(err, lantern.ErrNotFound) {
			t.Errorf("a choice stopped: %v", err)
		}
		must(c.StopAllTelemetry(ctx))
		if page, err := c.TelemetryPage(ctx, 0, ""); err != nil || len(page.Items) != 0 {
			t.Errorf("%+v %v", page, err)
		}
	})
}
