// SPDX-License-Identifier: MIT

package client_test

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/client"
	"github.com/boreale-labs/lantern-sdk/go/internal/demo"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
	"github.com/boreale-labs/lantern-sdk/go/server"
)

// The rankings between Go and Python (testdata/rankings.py): the Go client on the specification's reference server, and
// the Python library's client on the Go server.

func rankingsHarness(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(filepath.Join("testdata", "rankings.py"))
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// lastWeek is the week before this one: over, and within the period.
func lastWeek() string { return lantern.WeekOf(time.Now().UTC().AddDate(0, 0, -7)) }

// shareGames agrees to the use rankings, and says that the console played these games last week and has them.
func shareGames(t *testing.T, c *client.Client, accounts int64, games ...string) {
	t.Helper()
	ctx := context.Background()
	first, err := c.PlanTelemetry(ctx, lantern.TelemetryAgreement{})
	if err != nil {
		t.Fatal(err)
	}
	if first.Ask == nil || !slices.Contains(first.Ask.Uses, "rankings") || first.Ask.RankingsAccounts != accounts {
		t.Fatalf("asked: %+v", first.Ask)
	}
	agreed, err := first.Answered(first.Ask.Sections, []string{"rankings"})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := c.PlanTelemetry(ctx, agreed)
	if err != nil {
		t.Fatal(err)
	}
	model := "switch-oled"
	content := lantern.TelemetryContent{System: &lantern.TelemetrySystem{Model: &model}, Play: &lantern.TelemetryPlay{FirstWeek: lastWeek(), LastWeek: lastWeek()}}
	for _, g := range games {
		content.Apps = append(content.Apps, lantern.TelemetryApp{TitleID: g, AppID: g, Type: "base"})
		content.Play.Titles = append(content.Play.Titles, lantern.TelemetryPlayTitles{TitleID: g, Weeks: map[string]int64{lastWeek(): 60}})
	}
	document, err := plan.Document(lantern.ClientApp{Name: "ExampleShelf", Version: "2.7.0"}, content)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := c.SendTelemetry(ctx, aConsole, aShelf, document, agreed, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(entry.Sections, []string{"apps", "play"}) || !slices.Equal(entry.Uses, []string{"rankings"}) {
		t.Errorf("kept: %+v", entry)
	}
}

func TestReferenceRankings(t *testing.T) {
	ctx := context.Background()
	var ref struct {
		URL    string
		Tokens []string
		Games  map[string]string
	}
	startHarness(t, &ref, rankingsHarness(t), "serve", "2")
	if len(ref.Games) < 3 {
		t.Fatalf("too few games: %v", ref.Games)
	}
	games := slices.Sorted(maps.Keys(ref.Games))[:3]
	var c *client.Client
	for _, token := range ref.Tokens { // two accounts, as many as a game needs
		var err error
		if c, err = client.New(ref.URL, client.Options{Token: token, Platform: "switch"}); err != nil {
			t.Fatal(err)
		}
		shareGames(t, c, 2, games...)
	}
	sections, err := c.Sections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, g := range games {
		want = append(want, ref.Games[g])
	}
	slices.Sort(want)
	seen := map[string]bool{}
	for _, s := range sections.Sections {
		kind := lantern.RankingOf(&s)
		seen[kind] = true
		got := slices.Sorted(slices.Values(s.Apps))
		if !slices.Equal(got, want) || s.Calculated == nil || (kind != "most-installed" && (s.Period == nil || s.Period.LastWeek != lastWeek())) {
			t.Errorf("%s: %+v, not of %v", kind, s, want)
		}
	}
	if !seen["most-played"] || !seen["most-installed"] || seen["rising"] || seen[""] {
		t.Errorf("given: %v", seen)
	}
}

func TestReferenceRankingsOfThePythonClient(t *testing.T) {
	lib, err := demo.Library()
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"library", "account"}
	accounts := server.NewMemoryAccounts(server.User{Name: "lea", Scopes: scopes}, server.User{Name: "noa", Scopes: scopes})
	for _, user := range []string{"lea", "noa"} {
		if _, err := accounts.AddToken("et_"+user, user, "console", scopes, server.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	s, err := server.New(lib, server.Options{UID: demo.UID, Name: "Test shelf", Accounts: accounts, Telemetry: server.NewMemoryTelemetry(),
		TelemetrySettings: server.TelemetrySettings{Uses: []string{"rankings"}, RankingsAccounts: 2}})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s)
	defer srv.Close()
	c, err := client.New(srv.URL, client.Options{Token: "et_lea", Platform: "switch"})
	if err != nil {
		t.Fatal(err)
	}
	games := []string{"0100AB1200010000", "0100CD3400020000", "0100EF5600030000"}
	shareGames(t, c, 2, games...)
	cmd := exec.Command(testutil.Python(t, "Python library"), append([]string{rankingsHarness(t), "client", srv.URL, "et_noa", lastWeek()}, games...)...)
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONDONTWRITEBYTECODE=1")
	var said bytes.Buffer
	cmd.Stderr = &said
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%v\n%s", err, said.String())
	}
	var theirs map[string]lantern.Section
	if err := json.Unmarshal(out, &theirs); err != nil {
		t.Fatal(err)
	}
	ours, err := c.Sections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, s := range ours.Sections {
		if kind := lantern.RankingOf(&s); kind != "" {
			found++
			if their := theirs[kind]; len(s.Apps) != 3 || !slices.Equal(their.Apps, s.Apps) || their.Title != s.Title {
				t.Errorf("%s: Python reads %+v, Go %+v", kind, their, s)
			}
		}
	}
	if found != 2 || len(theirs) != 2 {
		t.Errorf("Go reads %d rankings, Python %v", found, theirs)
	}
}
