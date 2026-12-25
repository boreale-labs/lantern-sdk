// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The rankings of a server's games (SPEC.md § 5.10, § 6.5): the vectors, how the server counts, keeps and gives them, and
// the client that reads them.

const (
	copper  = "0100CD3400020000" // these and lumen are the demo's Switch games, in the order of their names: copper,
	tide    = "0100EF5600030000" // lumen, tide, orchard
	orchard = "0100AA7800040000"
)

func TestRankingsVectors(t *testing.T) {
	var vectors struct {
		Rankings struct {
			Calculated string
			Period     lantern.SectionsSectionsPeriod
			Library    []struct {
				Platform, Name string
				TitleID        string `json:"title_id"`
			}
			Cases []struct {
				Name     string
				Accounts int
				Entries  []struct {
					Account, Platform, Console string
					DeviceID                   string `json:"device_id"`
					Uses                       []string
					Told                       int64 `json:"rankings_accounts"`
					Play                       *lantern.TelemetryPlay
					Apps                       []lantern.TelemetryApp
				}
				Downloads []struct {
					Account, Platform, Day string
					DeviceID               string `json:"device_id"`
					TitleID                string `json:"title_id"`
				}
				Rankings map[string][]string
			}
		}
	}
	testutil.Vectors(t, "telemetry", &vectors)
	v := vectors.Rankings
	if len(v.Cases) == 0 {
		t.Fatal("no vectors")
	}
	dayOf := func(text string) time.Time {
		t.Helper()
		day, err := time.Parse(time.DateOnly, text)
		if err != nil {
			t.Fatal(err)
		}
		return day
	}
	names := map[server.Game]string{}
	for _, g := range v.Library {
		names[server.Game{Platform: g.Platform, TitleID: g.TitleID}] = g.Name
	}
	for _, c := range v.Cases {
		in := server.RankingInput{Accounts: c.Accounts, Day: dayOf(v.Calculated), Names: names, WholePeriod: c.Downloads != nil}
		for _, e := range c.Entries {
			in.Shares = append(in.Shares, server.RankingShare{User: e.Account, Platform: e.Platform, Console: e.Console, DeviceID: e.DeviceID,
				Uses: e.Uses, RankingsAccounts: e.Told, Play: e.Play, Apps: e.Apps})
		}
		for _, d := range c.Downloads {
			in.Downloads = append(in.Downloads, server.RankingDownload{User: d.Account, DeviceID: d.DeviceID, Time: dayOf(d.Day),
				Game: server.Game{Platform: d.Platform, TitleID: d.TitleID}})
		}
		found := server.CountRankings(in)
		got := map[string][]string{}
		for kind, games := range found.Kinds {
			got[kind] = []string{}
			for _, g := range games {
				got[kind] = append(got[kind], g.TitleID)
			}
		}
		if !reflect.DeepEqual(got, c.Rankings) {
			t.Errorf("%s: %v, not %v", c.Name, got, c.Rankings)
		}
		if found.FirstWeek != v.Period.FirstWeek || found.LastWeek != v.Period.LastWeek || found.Calculated != v.Calculated || found.Accounts != c.Accounts {
			t.Errorf("%s: %+v", c.Name, found)
		}
	}
}

func TestAPeriodIsOfWeeksThatAreOver(t *testing.T) {
	for day, want := range map[string][2]string{
		"2026-12-20T23:59:59Z": {"2026-W47", "2026-W50"}, "2026-12-21T00:00:00Z": {"2026-W48", "2026-W51"},
		"2026-12-27T23:59:59Z": {"2026-W48", "2026-W51"}, "2027-01-04T01:00:00+02:00": {"2026-W49", "2026-W52"},
		"2027-01-04T00:00:00Z": {"2026-W50", "2026-W53"},
	} {
		at, err := time.Parse(time.RFC3339, day)
		if err != nil {
			t.Fatal(err)
		}
		if r := server.CountRankings(server.RankingInput{Accounts: 1, Day: at}); r.FirstWeek != want[0] || r.LastWeek != want[1] {
			t.Errorf("%s: %s to %s", day, r.FirstWeek, r.LastWeek)
		}
	}
}

// ranked is a document for the rankings, of a console that played and has these games, with changes.
func ranked(told int, changes map[string]any, games ...string) map[string]any {
	apps, titles := []any{}, []any{}
	for _, g := range games {
		apps = append(apps, map[string]any{"title_id": g, "app_id": g, "type": "base", "version_code": 0})
		titles = append(titles, map[string]any{"title_id": g, "weeks": map[string]any{"2026-W51": 60}})
	}
	return changedBy(with(map[string]any{"uses": []string{"rankings"}, "rankings_accounts": told, "system": nil, "apps": apps,
		"play": map[string]any{"first_week": "2026-W43", "last_week": "2026-W52", "partial": []string{"2026-W43", "2026-W52"}, "titles": titles}}, changes))
}

func rankingHousehold(t *testing.T, store server.TelemetryStore) *household {
	return newHousehold(t, store, server.TelemetrySettings{Uses: []string{"view", "rankings"}, RankingsAccounts: 1})
}

// baseOf is the id of the app that stands for a game: its newest base.
func (d *household) baseOf(titleID string) string {
	d.t.Helper()
	apps, err := d.lib.Apps(context.Background())
	if err != nil {
		d.t.Fatal(err)
	}
	for _, a := range apps {
		if a.TitleID == titleID && a.Type == "base" {
			return a.ID
		}
	}
	d.t.Fatalf("no game %s", titleID)
	return ""
}

func (d *household) bases(titleIDs ...string) (ids []string) {
	for _, id := range titleIDs {
		ids = append(ids, d.baseOf(id))
	}
	return ids
}

// sections are what a caller gets; no token, no caller.
func (d *household) sections(token, query string) []lantern.Section {
	d.t.Helper()
	var headers []string
	if token != "" {
		headers = []string{"Authorization", "Bearer " + token}
	}
	r := d.get("/sections"+query, headers...)
	if r.StatusCode != 200 {
		d.t.Fatalf("GET /sections%s: %d %s", query, r.StatusCode, r.body)
	}
	r.valid(d.t, "sections")
	var doc lantern.Sections
	r.json(d.t, &doc)
	return doc.Sections
}

// given are the rankings a caller gets, in their order.
func (d *household) given(token string) []lantern.Section {
	d.t.Helper()
	return slices.DeleteFunc(d.sections(token, ""), func(s lantern.Section) bool { return lantern.RankingOf(&s) == "" })
}

func rankingKindsOf(sections []lantern.Section) (kinds []string) {
	for _, s := range sections {
		kinds = append(kinds, *s.Kind)
	}
	return kinds
}

// mostPlayed is that ranking, as lea gets it.
func (d *household) mostPlayed() lantern.Section {
	d.t.Helper()
	for _, s := range d.given("et_lea") {
		if *s.Kind == "most-played" {
			return s
		}
	}
	d.t.Fatal("no most-played")
	return lantern.Section{}
}

func (d *household) rankings() *server.Rankings {
	d.t.Helper()
	found, err := d.s.Rankings(context.Background())
	if err != nil {
		d.t.Fatal(err)
	}
	return found
}

func (d *household) days(n int) { d.clk.advance(time.Duration(n) * 24 * time.Hour) }

// From 1, any number, 5 until it is chosen; and nothing said of it without the use. L-5.10-46
func TestTheNumberOfAccountsIsAnnouncedAndItsOwnersChoice(t *testing.T) {
	d := newHousehold(t, server.NewMemoryTelemetry(), server.TelemetrySettings{Uses: []string{"rankings"}})
	for _, c := range [][2]int{{0, 5}, {1, 1}, {3, 3}, {10, 10}, {7, 7}, {250, 250}} {
		d.set(server.TelemetrySettings{Uses: []string{"rankings"}, RankingsAccounts: c[0]})
		if said := d.hello("et_lea").Limits.RankingsAccounts; said == nil || *said != int64(c[1]) {
			t.Errorf("%d: %v", c[0], said)
		}
	}
	d.set(server.TelemetrySettings{Uses: []string{"view"}, RankingsAccounts: 3})
	if said := d.hello("et_lea").Limits.RankingsAccounts; said != nil {
		t.Errorf("without the use: %d", *said)
	}
}

func TestRankingTitles(t *testing.T) {
	for what, titles := range map[string]map[string]map[string]string{
		"an unknown kind": {"most-hated": {"en": "Most hated"}}, "no title": {"rising": {}}, "no language": {"rising": {"": "Rising"}},
		"an empty title": {"rising": {"en": ""}}, "two lines": {"rising": {"en": "Ri\nsing"}},
	} {
		if _, err := server.New(server.NewMemoryLibrary("/api/lantern"), server.Options{UID: uid, Name: "x", RankingTitles: titles}); err == nil || !strings.Contains(err.Error(), "RankingTitles") {
			t.Errorf("%s: %v", what, err)
		}
	}
	d := &household{desk: newDesk(t, server.Options{Telemetry: server.NewMemoryTelemetry(),
		TelemetrySettings: server.TelemetrySettings{Uses: []string{"rankings"}, RankingsAccounts: 1},
		RankingTitles:     map[string]map[string]string{"most-played": {"en": "Played a lot", "fr": "Les plus joués"}}})}
	d.records = d.s.Telemetry()
	d.clk.advance(time.Date(2026, 12, 21, 9, 30, 12, 0, time.UTC).Sub(d.clk.now()))
	d.sent("et_lea", oneEntry, ranked(1, nil, lumen, copper, tide), 201)
	for language, want := range map[string]string{"fr-CA, en;q=0.5": "Les plus joués", "en": "Played a lot", "de": "Played a lot"} {
		var doc lantern.Sections
		d.as("et_lea", "GET", "/sections", nil, "Accept-Language", language).json(t, &doc)
		titles := map[string]string{}
		for _, s := range doc.Sections {
			titles[s.ID] = s.Title
		}
		if titles["ranking-most-played"] != want || titles["ranking-rising"] != "Rising" {
			t.Errorf("%s: %v", language, titles)
		}
	}
}

// Beside the library's own shelves, which everyone still sees. L-5.10-52, L-5.10-53, L-5.10-55, L-6.5-3
func TestRankingsAreGivenToTheAccountsInOrder(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := &household{desk: newDesk(t, server.Options{Public: true, Telemetry: store,
			TelemetrySettings: server.TelemetrySettings{Uses: []string{"view", "rankings"}, RankingsAccounts: 1}}), store: store}
		d.records = d.s.Telemetry()
		d.clk.advance(time.Date(2026, 12, 21, 9, 30, 12, 0, time.UTC).Sub(d.clk.now()))
		d.pair("et_deck", "lea", []string{"library"}, server.IssueOptions{})
		d.sent("et_lea", oneEntry, ranked(1, nil, lumen, copper, tide), 201)
		d.sent("et_noa", otherEntry, ranked(1, nil, tide), 201)
		found := d.given("et_lea")
		d.equal("kinds", rankingKindsOf(found), "most-played", "rising", "most-installed")
		for i, s := range found {
			d.equal(*s.Kind, s.Apps, d.bases(tide, copper, lumen)...)
			if s.ID != "ranking-"+*s.Kind || s.Title != []string{"Most played", "Rising", "Most installed"}[i] || *s.Calculated != "2026-12-21" {
				t.Errorf("%+v", s)
			}
			if installed := *s.Kind == "most-installed"; installed != (s.Period == nil) || !installed && (s.Period.FirstWeek != "2026-W48" || s.Period.LastWeek != "2026-W51") {
				t.Errorf("%s: the period %+v", *s.Kind, s.Period)
			}
		}
		if deck := d.given("et_deck"); !reflect.DeepEqual(deck, found) {
			t.Errorf("who may read the library, telemetry or not: %+v", deck)
		}
		var shelves []string
		for _, s := range d.sections("", "") {
			shelves = append(shelves, s.ID)
		}
		d.equal("without a token", shelves, "new", "co-op")
		if other := d.sections("et_lea", "?platform=ps5"); len(other) != 0 {
			t.Errorf("of another platform: %+v", other)
		}
	})
}

// shelfless is a library that curates nothing.
type shelfless struct{ *server.MemoryLibrary }

func (shelfless) Families() []string { return []string{"titles", "changes", "homebrew", "cheats"} }

// Where the library has no shelf of its own, the family is at 0 without a token, even on a public server. L-5.10-55
func TestWithoutATokenThereIsNoRanking(t *testing.T) {
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: everyday})
	if _, err := accounts.AddToken("et_lea", "lea", "console", everyday, server.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	d := &household{desk: &desk{keep: &keep{fixture: newFixtureOver(t, shelfless{lib}, server.Options{Public: true, Accounts: accounts,
		Telemetry: server.NewMemoryTelemetry(), TelemetrySettings: server.TelemetrySettings{Uses: []string{"rankings"}}})}}}
	d.records = d.s.Telemetry()
	if n := d.hello("").Features["sections"]; n != 0 {
		t.Errorf("announced without a token: %d", n)
	}
	d.get("/sections").problem(t, 401, "unauthorized")
	if n, found := d.hello("et_lea").Features["sections"], d.sections("et_lea", ""); n != 1 || len(found) != 0 {
		t.Errorf("with one: %d, %+v", n, found)
	}
	d.set(server.TelemetrySettings{Uses: []string{"view"}})
	if n := d.hello("et_lea").Features["sections"]; n != 0 {
		t.Errorf("without the use: %d", n)
	}
	d.as("et_lea", "GET", "/sections", nil).problem(t, 404, "not_found")
}

// L-6.5-3
func TestWhatACallerMayNotSeeIsNotCountedAmongTheThree(t *testing.T) {
	d := rankingHousehold(t, server.NewMemoryTelemetry())
	age := int64(0) // one of the three is rated
	d.pair("et_kid", "lea", everyday, server.IssueOptions{RatingCap: &lantern.RatingCap{Age: &age}})
	d.sent("et_lea", oneEntry, ranked(1, nil, lumen, copper, tide), 201)
	if n := len(d.mostPlayed().Apps); n != 3 {
		t.Errorf("%d apps", n)
	}
	if found := d.given("et_kid"); len(found) != 0 {
		t.Errorf("two games are a ranking: %+v", found)
	}
}

// What one person changes shows the week after; a server that starts again counts no more. L-5.10-51, L-5.10-54
func TestRankingsAreCountedOnceAWeek(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := rankingHousehold(t, store)
		d.sent("et_lea", oneEntry, ranked(1, nil, lumen, copper, tide), 201)
		first := d.mostPlayed()
		d.sent("et_noa", otherEntry, ranked(1, nil, tide), 201)
		d.days(6)
		if again := d.mostPlayed(); !reflect.DeepEqual(again, first) {
			t.Errorf("within the week: %+v", again)
		}
		lib, err := demo.Library()
		if err != nil {
			t.Fatal(err)
		}
		restarted, err := server.New(lib, server.Options{UID: uid, Name: "x", Accounts: d.accounts, Now: d.clk.now, Telemetry: store,
			TelemetrySettings: server.TelemetrySettings{Uses: []string{"view", "rankings"}, RankingsAccounts: 1}})
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Shutdown()
		if found, err := restarted.Rankings(context.Background()); err != nil || found.Calculated != "2026-12-21" {
			t.Errorf("started again: %+v %v", found, err)
		}
		d.days(1)
		after := d.mostPlayed()
		if *after.Calculated != "2026-12-28" || after.Period.FirstWeek != "2026-W49" || after.Period.LastWeek != "2026-W52" {
			t.Errorf("the week after: %+v", after)
		}
		d.equal("the week after", after.Apps, d.bases(tide, copper, lumen)...)
	})
}

// Rankings that the store keeps and this library does not read are counted again.
func TestRankingsThatAreNotReadAreCountedAgain(t *testing.T) {
	d := rankingHousehold(t, server.NewMemoryTelemetry())
	d.sent("et_lea", oneEntry, ranked(1, nil, lumen, copper, tide), 201)
	for _, bad := range []string{`null`, `[]`, `{}`, `{"period":[]}`, `{"period":["2026-W48","2026-W51"],"accounts":1}`, `{"period":["2026-W48","2026-W51"],"accounts":1,"kinds":[]}`} {
		if err := d.store.KeepRankings(context.Background(), []byte(bad)); err != nil {
			t.Fatal(err)
		}
		if n := len(d.rankings().Kinds["most-played"]); n != 3 {
			t.Errorf("%s: %d games", bad, n)
		}
	}
}

// Who was told more is not counted until they agree again. L-5.10-49, L-5.10-52, L-5.10-54
func TestAHigherNumberCountsAgainAndALowerOneWaits(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := rankingHousehold(t, store)
		of := func(accounts int) {
			t.Helper()
			d.set(server.TelemetrySettings{Uses: []string{"view", "rankings"}, RankingsAccounts: accounts})
		}
		games := []string{lumen, copper, tide}
		of(2)
		both := uses("view", "rankings")
		d.sent("et_lea", oneEntry, ranked(2, both, games...), 201)
		d.sent("et_noa", otherEntry, ranked(2, both, games...), 201)
		if n := len(d.given("et_lea")); n != 3 {
			t.Errorf("%d rankings", n)
		}
		of(3)
		if n := len(d.given("et_lea")); n != 0 {
			t.Errorf("not at once: %d", n)
		}
		of(1)
		if n := len(d.given("et_lea")); n != 0 {
			t.Errorf("before the next week: %d", n)
		}
		entry := d.entry(oneEntry)
		d.equal("the uses left", entry.Uses, "view")
		if entry.Telemetry.RankingsAccounts != nil {
			t.Error("a number of accounts without the use")
		}
		again := map[string]any{"consent": secondOne}
		// for the rankings alone, nothing is left of it
		d.json("et_lea", "PUT", oneEntry, ranked(2, again, games...)).problem(t, 403, "forbidden")
		d.sent("et_lea", oneEntry, ranked(1, again, games...), 200)
		d.days(7)
		// a week told in part says nothing of a rise
		d.equal("the week after", rankingKindsOf(d.given("et_lea")), "most-played", "most-installed")
	})
}

// L-5.10-22, L-5.10-44
func TestForTheRankingsAloneNothingElseIsKept(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := newHousehold(t, store, server.TelemetrySettings{Uses: []string{"view", "rankings", "history"}, RankingsAccounts: 1})
		system := map[string]any{"model": "switch-oled"}
		entry := d.sent("et_lea", oneEntry, ranked(1, map[string]any{"system": system, "homebrew": []any{}}, lumen), 201)
		d.equal("uses", entry.Uses, "rankings")
		d.equal("sections", entry.Sections, "apps", "play")
		if told := d.entry(oneEntry).Telemetry.RankingsAccounts; told == nil || *told != 1 {
			t.Errorf("told: %v", told)
		}
		wide := func(changes map[string]any) map[string]any {
			return ranked(1, with(map[string]any{"uses": []string{"view", "rankings", "history"}, "history_days": 30, "system": system}, changes), lumen)
		}
		d.sent("et_lea", oneEntry, wide(nil), 200)
		for use, want := range map[string]bool{"rankings": false, "view": true} {
			document, err := d.records.Document(context.Background(), keyOf(theConsole), use)
			if err != nil || document == nil || (document.System != nil) != want || document.Apps == nil || document.Play == nil {
				t.Errorf("read for %s: %+v %v", use, document, err)
			}
			if h := d.history(use); (h != nil) != want {
				t.Errorf("the history for %s: %+v", use, h)
			}
		}
		// Each way for the other use to end takes what it alone read.
		holds := func(what string, want bool) {
			t.Helper()
			if strings.Contains(d.everything(), "switch-oled") != want {
				t.Errorf("%s: the console's model is kept: %v", what, !want)
			}
		}
		again := map[string]any{"consent": secondOne}
		d.erase("et_lea", oneEntry+"/view", 204)
		holds("the use stopped", false)
		d.equal("sections", d.entry(oneEntry).Sections, "apps", "play")
		d.sent("et_lea", oneEntry, wide(again), 200)
		holds("agreed to again", true)
		d.sent("et_lea", oneEntry, wide(with(again, uses("rankings", "history"))), 200)
		holds("another document", false)
		d.sent("et_lea", oneEntry, wide(again), 200)
		d.set(server.TelemetrySettings{Uses: []string{"rankings", "history"}, RankingsAccounts: 1})
		holds("no longer offered", false)
	})
}

// A person leaves the next count, and the lists go at once with the use. L-5.10-28, L-5.10-56
func TestStoppingTheRankings(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		d := rankingHousehold(t, store)
		games := []string{lumen, copper, tide}
		d.sent("et_lea", oneEntry, ranked(1, nil, games...), 201)
		if n := len(d.given("et_lea")); n != 3 {
			t.Errorf("%d rankings", n)
		}
		d.erase("et_lea", oneEntry+"/rankings", 204)
		if left, n := d.list("et_lea", "").Items, len(d.given("et_lea")); len(left) != 0 || n != 3 {
			t.Errorf("the lists already made name nobody: %d entries, %d rankings", len(left), n)
		}
		d.days(7)
		if n := len(d.given("et_lea")); n != 0 {
			t.Errorf("the week after: %d", n)
		}
		d.sent("et_lea", oneEntry, ranked(1, map[string]any{"consent": secondOne}, games...), 201)
		d.days(7)
		if n := len(d.given("et_lea")); n != 2 {
			t.Errorf("agreed to again: %d", n)
		}
		before := d.records.Settings()
		d.set(server.TelemetrySettings{Uses: []string{"view"}})
		if kept, err := store.Rankings(context.Background()); len(d.given("et_lea")) != 0 || kept != nil || err != nil || d.rankings() != nil {
			t.Errorf("turned off: %s %v", kept, err)
		}
		d.set(before)
		if n := len(d.given("et_lea")); n != 0 {
			t.Errorf("turned on again: %d", n)
		}
	})
}

func TestWhatTheOwnerLeavesOutOfTheRankings(t *testing.T) {
	d := rankingHousehold(t, server.NewMemoryTelemetry())
	d.sent("et_lea", oneEntry, ranked(1, nil, lumen, copper, tide, orchard), 201)
	d.equal("all of them", d.mostPlayed().Apps, d.bases(copper, lumen, tide, orchard)...)
	settings := d.records.Settings()
	some := settings
	some.Rankings = []string{"most-installed", "most-played"}
	d.set(some)
	d.equal("two lists", rankingKindsOf(d.given("et_lea")), "most-played", "most-installed")
	some.Rankings = []string{}
	d.set(some)
	d.equal("no list", rankingKindsOf(d.given("et_lea")))
	some = settings
	some.Sections = []string{"play"}
	d.set(some)
	d.equal("play alone", rankingKindsOf(d.given("et_lea")), "most-played", "rising")
	some = settings
	some.Unranked = []server.Game{{Platform: "switch", TitleID: lumen}, {Platform: "switch", TitleID: tide}}
	d.set(some)
	if found := d.given("et_lea"); len(found) != 0 {
		t.Errorf("two games are a ranking: %+v", found)
	}
}

// spied is an activity that says whose is read.
type spied struct {
	*server.MemoryActivity
	asked []string
}

func (s *spied) Activity(ctx context.Context, user string, since time.Time) ([]server.StoredActivity, error) {
	s.asked = append(s.asked, user)
	return s.MemoryActivity.Activity(ctx, user, since)
}

// Those of who agreed to it alone; and none when the activity does not go back to the first day of the period.
// L-5.10-41
func TestTheMostDownloaded(t *testing.T) {
	ctx, store, activity := context.Background(), server.NewMemoryTelemetry(), &spied{MemoryActivity: server.NewMemoryActivity()}
	settings := server.TelemetrySettings{Uses: []string{"rankings", "downloads"}, RankingsAccounts: 1}
	d := &household{desk: newDesk(t, server.Options{Telemetry: store, TelemetrySettings: settings, Activity: activity}), store: store}
	d.records = d.s.Telemetry()
	d.clk.advance(time.Date(2026, 12, 21, 9, 30, 12, 0, time.UTC).Sub(d.clk.now()))
	for _, who := range []struct{ token, path, user string }{{"et_lea", oneEntry, "lea"}, {"et_noa", otherEntry, "noa"}} {
		for _, game := range []string{lumen, copper, tide} {
			when := d.clk.now().AddDate(0, 0, -3)
			if _, err := activity.Add(ctx, server.StoredActivity{ID: "a_" + who.user + game, User: who.user, Kind: "download", Time: when,
				Device: "console", DeviceID: d.ids[who.token], Platform: "switch", TitleID: game}, when); err != nil {
				t.Fatal(err)
			}
		}
		agreed := uses("rankings", "downloads")
		if who.user == "noa" {
			agreed = nil
		}
		d.sent(who.token, who.path, ranked(1, agreed, lumen), 201)
	}
	activity.asked = nil
	games := []server.Game{{Platform: "switch", TitleID: copper}, {Platform: "switch", TitleID: lumen}, {Platform: "switch", TitleID: tide}}
	if found := d.rankings().Kinds["most-downloaded"]; !slices.Equal(found, games) {
		t.Errorf("%v", found)
	}
	d.equal("whose activity is read", activity.asked, "lea")
	d.equal("given", rankingKindsOf(d.given("et_lea")), "most-downloaded")

	restarted := func(activity server.ActivityStore, days int) *server.Rankings {
		t.Helper()
		lib, err := demo.Library()
		if err != nil {
			t.Fatal(err)
		}
		s, err := server.New(lib, server.Options{UID: uid, Name: "x", Accounts: d.accounts, Now: d.clk.now, Telemetry: store, TelemetrySettings: settings,
			Activity: activity, ActivityDays: days})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Shutdown()
		found, err := s.Rankings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return found
	}
	if _, there := restarted(nil, 0).Kinds["most-downloaded"]; there {
		t.Error("the activity is turned off, and the list still given")
	}
	for days, want := range map[int]bool{27: false, 30: true} {
		if err := store.KeepRankings(ctx, nil); err != nil {
			t.Fatal(err)
		}
		if _, there := restarted(activity, days).Kinds["most-downloaded"]; there != want {
			t.Errorf("an activity of %d days: %v", days, there)
		}
	}
}

// curated is a library with shelves of its own making.
type curated struct {
	*server.MemoryLibrary
	shelves []lantern.Section
}

func (c curated) Sections(context.Context, []string) ([]lantern.Section, error) {
	return c.shelves, nil
}

// A ranking comes from who agreed to it; a shelf of another kind is given as it is. L-5.10-57, L-6.5-2
func TestALibrarysOwnShelfIsNoRanking(t *testing.T) {
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	apps, err := lib.Apps(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	later, played, day := "a-kind-to-come", "most-played", "2026-12-21"
	mine := lantern.Section{ID: "mine", Title: "Mine", Apps: []string{apps[0].ID}, Kind: &later}
	f := newFixtureOver(t, curated{lib, []lantern.Section{mine,
		{ID: "false", Title: "Most played", Apps: []string{apps[0].ID}, Kind: &played, Calculated: &day}}}, server.Options{})
	var doc lantern.Sections
	r := f.get("/sections")
	r.valid(t, "sections")
	if r.json(t, &doc); len(doc.Sections) != 1 || !reflect.DeepEqual(doc.Sections[0], mine) {
		t.Errorf("%s", r.body)
	}
}

type lostRankings struct{ *server.MemoryTelemetry }

func (lostRankings) Rankings(context.Context) ([]byte, error) {
	return nil, errors.New("a disk that fails")
}

func TestRankingsOfAStoreThatFails(t *testing.T) {
	d := rankingHousehold(t, lostRankings{server.NewMemoryTelemetry()})
	if _, err := d.s.Rankings(context.Background()); err == nil {
		t.Error("nothing said")
	}
	if r := d.as("et_lea", "GET", "/sections", nil); r.StatusCode != 500 || strings.Contains(string(r.body), "disk") {
		t.Errorf("%d %s", r.StatusCode, r.body)
	}
}

// The client against the server, from the agreement to the list. L-5.10-45, L-5.10-47, L-6.5-1
func TestRankingsClient(t *testing.T) {
	onBothStores(t, func(t *testing.T, store server.TelemetryStore) {
		ctx := context.Background()
		d := newHousehold(t, store, server.TelemetrySettings{Uses: []string{"rankings"}, RankingsAccounts: 1})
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
		if first.Ask == nil || first.Ask.RankingsAccounts != 1 || !slices.Equal(first.Ask.Uses, []string{"rankings"}) {
			t.Fatalf("asked: %+v", first.Ask)
		}
		agreed, err := first.Answered(first.Ask.Sections, first.Ask.Uses)
		must(err)
		plan, err := c.PlanTelemetry(ctx, agreed)
		must(err)
		var play lantern.TelemetryPlay
		raw, err := json.Marshal(ranked(1, nil, lumen, copper, tide)["play"])
		must(errors.Join(err, json.Unmarshal(raw, &play)))
		model := "switch-oled"
		document, err := plan.Document(lantern.ClientApp{Name: "ExampleShelf", Version: "2.7.0"},
			lantern.TelemetryContent{System: &lantern.TelemetrySystem{Model: &model}, Play: &play})
		must(err)
		entry, err := c.SendTelemetry(ctx, theConsole, theShelf, document, agreed, "")
		must(err)
		d.equal("sections", entry.Sections, "play")
		sections, err := c.Sections(ctx)
		must(err)
		for _, s := range sections.Sections {
			if lantern.RankingOf(&s) == "most-played" {
				d.equal("most played", s.Apps, d.bases(copper, lumen, tide)...)
				return
			}
		}
		t.Errorf("no most-played: %+v", sections)
	})
}
