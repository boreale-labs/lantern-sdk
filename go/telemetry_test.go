// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

const (
	firstConsent, secondConsent = "Zk3vQ0s1T9bXhR7mWc2LpA", "b8NwYf6JrD1uEo5SaHi7Mg"
	theGame                     = "0100ABCD00010000"
)

// sameJSON is whether two values are the same document, whatever the order of their fields.
func sameJSON(t *testing.T, got, want any) bool {
	t.Helper()
	var values [2]any
	for i, v := range []any{got, want} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &values[i]); err != nil {
			t.Fatal(err)
		}
	}
	return reflect.DeepEqual(values[0], values[1])
}

type telemetryChoiceVector struct {
	Sections []string        `json:"sections"`
	Uses     []string        `json:"uses"`
	Days     json.RawMessage `json:"history_days"`
	Accounts int64           `json:"rankings_accounts"`
}

// is whether c says what the vector does.
func (v *telemetryChoiceVector) is(c *lantern.TelemetryChoice) bool {
	if v == nil || c == nil {
		return v == nil && c == nil
	}
	days := int64(0)
	if string(v.Days) == "null" {
		days = lantern.NoLimit
	} else if len(v.Days) > 0 {
		_ = json.Unmarshal(v.Days, &days)
	}
	return reflect.DeepEqual(v.Sections, c.Sections) && reflect.DeepEqual(v.Uses, c.Uses) && days == c.HistoryDays && v.Accounts == c.RankingsAccounts
}

// The vectors of telemetry: L-5.10-4, L-5.10-6, L-5.10-10, L-5.10-15, L-5.10-17, L-5.10-20, L-5.10-21, L-5.10-43
func TestTelemetryVectors(t *testing.T) {
	var vectors struct {
		Sent    map[string]*lantern.Telemetry `json:"sent"`
		Minutes []struct {
			Name     string
			Document string
			TitleID  string `json:"title_id"`
			Week     string
			Minutes  *int64
			Whole    bool
		} `json:"minutes"`
		Plans []struct {
			Name        string
			Telemetry   *lantern.HandshakeTelemetry
			HistoryDays *int64 `json:"history_days"`
			Accounts    *int64 `json:"rankings_accounts"`
			Agreed      map[string]any
			Ask, Send   *telemetryChoiceVector
		} `json:"plans"`
		Documents []struct {
			Name     string
			Document json.RawMessage
			Kept     json.RawMessage
			Status   int
			Code     string
		} `json:"documents"`
		Entries []struct {
			Name  string
			Entry json.RawMessage
		} `json:"entries"`
	}
	testutil.Vectors(t, "telemetry", &vectors)
	if len(vectors.Minutes) == 0 || len(vectors.Plans) == 0 || len(vectors.Documents) == 0 || len(vectors.Entries) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Minutes {
		want := lantern.Played{Known: c.Minutes != nil, Whole: c.Whole}
		if c.Minutes != nil {
			want.Minutes = *c.Minutes
		}
		if got := lantern.MinutesPlayed(vectors.Sent[c.Document], c.TitleID, c.Week); got != want {
			t.Errorf("%s: %+v, not %+v", c.Name, got, want)
		}
	}
	for _, c := range vectors.Plans {
		var agreed lantern.TelemetryAgreement
		if c.Agreed != nil {
			c.Agreed["consent"] = firstConsent
			raw, _ := json.Marshal(c.Agreed)
			if err := json.Unmarshal(raw, &agreed); err != nil {
				t.Fatalf("%s: %v", c.Name, err)
			}
		}
		days := int64(lantern.NoLimit)
		if c.HistoryDays != nil {
			days = *c.HistoryDays
		}
		accounts := int64(0)
		if c.Accounts != nil {
			accounts = *c.Accounts
		}
		if p := lantern.PlanTelemetry(c.Telemetry, days, accounts, agreed); !c.Ask.is(p.Ask) || !c.Send.is(p.Send) {
			t.Errorf("%s: ask %+v, send %+v", c.Name, p.Ask, p.Send)
		}
	}
	for _, c := range vectors.Documents {
		value, err := lantern.LoadJSON(c.Document, lantern.LoadOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		got, err := lantern.ReadTelemetry(value)
		if c.Kept == nil {
			var de *lantern.DocumentError
			if c.Status != 400 || c.Code != "bad_request" || !errors.As(err, &de) {
				t.Errorf("%s: %v, %v", c.Name, got, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if got["schema"] = 1; !sameJSON(t, got, c.Kept) {
			t.Errorf("%s: %v", c.Name, got)
		}
	}
	// One none of whose uses is left is read like another; a document that is sent needs a use.
	for _, c := range vectors.Entries {
		var entry lantern.TelemetryEntry
		if err := json.Unmarshal(c.Entry, &entry); err != nil {
			t.Errorf("%s: %v", c.Name, err)
			continue
		}
		if entry.Telemetry == nil || !reflect.DeepEqual(entry.Uses, entry.Telemetry.Uses) || !sameJSON(t, entry, c.Entry) {
			t.Errorf("%s: %+v", c.Name, entry)
			continue
		}
		var raw struct{ Telemetry json.RawMessage }
		if err := json.Unmarshal(c.Entry, &raw); err != nil {
			t.Fatal(err)
		}
		value, err := lantern.LoadJSON(raw.Telemetry, lantern.LoadOptions{})
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if _, err := lantern.ReadTelemetry(value); (err == nil) != (len(entry.Uses) > 0) {
			t.Errorf("%s, as one sent: %v", c.Name, err)
		}
	}
}

// What the vectors do not reach of a document: each is refused, and the refusal does not say what the field held.
func TestTelemetryDocumentsRefused(t *testing.T) {
	const good = `{"consent":"` + firstConsent + `","uses":["view"],"app":{"name":"ExampleShelf","version":"2.7.0"}`
	for _, part := range []string{
		`"refused":"play"`, `"refused":["Mira"]`, `"system":[]`, `"system":{"model":"Mira!"}`, `"system":{"version":"Mira\u0007"}`,
		`"system":{"version":" "}`, `"system":{"custom":{}}`, `"system":{"custom":{"name":"mira!"}}`, `"system":{"modules":[{"id":"org.example.mira"}]}`,
		`"system":{"modules":[1]}`, `"apps":{}`, `"apps":null`, `"apps":[{"title_id":"1","app_id":"1","type":"base","version_code":1.0}]`,
		`"apps":[{"title_id":"1","app_id":"1","type":"base","version_code":-1}]`, `"homebrew":[{"version":"1"}]`,
		`"homebrew":[{"name":"Mira","source":"mira"}]`, `"play":{"first_week":"2026-W52","last_week":"2026-W51","titles":[]}`,
		`"play":{"first_week":"2026-W51","last_week":"2026-W52","titles":[],"partial":["2026-W52","2026-W52"]}`,
		`"play":{"first_week":"2026-W51","last_week":"2026-W52","titles":[],"partial":["2026-W53"]}`,
		`"play":{"first_week":"2026-W51","last_week":"2026-W52","titles":[{"title_id":"1","weeks":{"2026-W52":1.5}}]}`,
	} {
		value, err := lantern.LoadJSON([]byte(good+","+part+"}"), lantern.LoadOptions{})
		if err != nil {
			t.Fatal(part, err)
		}
		if _, err := lantern.ReadTelemetry(value); err == nil || strings.Contains(strings.ToLower(err.Error()), "mira") {
			t.Errorf("%s: %v", part, err)
		}
	}
	for _, whole := range []any{nil, []any{}, map[string]any{}, map[string]any{"consent": "short"}} {
		if _, err := lantern.ReadTelemetry(whole); err == nil {
			t.Errorf("%v taken", whole)
		}
	}
}

var (
	telemetryOffer = &lantern.HandshakeTelemetry{Sections: []string{"system", "apps", "play"}, Uses: []string{"view", "statistics", "history"}}
	telemetryApp   = lantern.ClientApp{Name: "ExampleShelf", Version: "2.7.0"}
)

func telemetrySystem() *lantern.TelemetrySystem {
	model, version := "switch-oled", "23.0.1"
	return &lantern.TelemetrySystem{Model: &model, Version: &version}
}

func answered(t *testing.T, p lantern.TelemetryPlan, sections, uses []string) lantern.TelemetryAgreement {
	t.Helper()
	a, err := p.Answered(sections, uses)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// What was refused is not asked again, and a new consent is drawn only for a yes: L-5.10-9, L-5.10-10, L-5.10-14
func TestTelemetryAgreementFromTheFirstQuestionToTheLast(t *testing.T) {
	plan := func(days int64, a lantern.TelemetryAgreement) lantern.TelemetryPlan {
		return lantern.PlanTelemetry(telemetryOffer, days, 0, a)
	}
	is := func(what string, got *lantern.TelemetryChoice, sections, uses []string, days int64) {
		t.Helper()
		if got == nil || !reflect.DeepEqual(*got, lantern.TelemetryChoice{Sections: sections, Uses: uses, HistoryDays: days}) {
			t.Errorf("%s: %+v", what, got)
		}
	}
	first := plan(30, lantern.TelemetryAgreement{})
	if first.Send != nil {
		t.Error("something may leave before anything was asked")
	}
	none := answered(t, first, nil, nil)
	if p := plan(30, none); none.Consent != "" || p.Ask != nil || p.Send != nil {
		t.Errorf("refused: %+v", p)
	}
	some := answered(t, first, []string{"system"}, []string{"view", "history"})
	if !lantern.ConsentPattern.MatchString(some.Consent) {
		t.Errorf("consent %q", some.Consent)
	}
	then := plan(30, some)
	if then.Ask != nil || !reflect.DeepEqual(then.Refused, []string{"apps", "play"}) {
		t.Errorf("then: %+v", then)
	}
	is("sent", then.Send, []string{"system"}, []string{"view", "history"}, 30)

	more := plan(lantern.NoLimit, some) // the history is now kept without a limit
	is("asked again", more.Ask, []string{}, []string{"history"}, lantern.NoLimit)
	is("until they answer, as it was", more.Send, []string{"system"}, []string{"view", "history"}, 30)
	refused := answered(t, more, nil, nil)
	if refused.Consent != some.Consent || plan(lantern.NoLimit, refused).Ask != nil || refused.Accepted.HistoryDays != 30 {
		t.Errorf("a longer history refused: %+v", refused)
	}
	accepted := answered(t, more, nil, []string{"history"})
	if accepted.Consent == "" || accepted.Consent == some.Consent {
		t.Error("no new consent")
	}
	is("a longer history accepted", plan(lantern.NoLimit, accepted).Send, []string{"system"}, []string{"view", "history"}, lantern.NoLimit)
	if _, err := then.Answered(nil, []string{"view"}); err == nil {
		t.Error("there was nothing to ask")
	}
	if _, err := first.Answered(nil, []string{"messages"}); err == nil {
		t.Error("agreed to what was not asked")
	}
}

func TestTelemetryAgreementIsKeptAsJSON(t *testing.T) {
	first := lantern.PlanTelemetry(telemetryOffer, lantern.NoLimit, 0, lantern.TelemetryAgreement{})
	short := lantern.PlanTelemetry(telemetryOffer, 30, 0, lantern.TelemetryAgreement{})
	for i, a := range []lantern.TelemetryAgreement{
		{Told: lantern.TelemetryChoice{Sections: []string{}, Uses: []string{}}, Accepted: lantern.TelemetryChoice{Sections: []string{}, Uses: []string{}}},
		answered(t, first, nil, nil), answered(t, first, []string{"system"}, []string{"view"}),
		answered(t, first, []string{"system"}, []string{"view", "history"}),
		answered(t, short, []string{"apps"}, []string{"statistics", "history"}).Without("history"),
	} {
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var back lantern.TelemetryAgreement
		if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back, a) {
			t.Errorf("%d: %+v, not %+v (%v)", i, back, a, err)
		}
	}
	const told = `"told":{"sections":["system"],"uses":["view"]},"sections":[]`
	var back lantern.TelemetryAgreement
	if err := json.Unmarshal([]byte(`{"schema":2,`+told+`,"uses":[]}`), &back); !errors.Is(err, lantern.ErrNewerSchema) {
		t.Errorf("a newer one: %v", err)
	}
	for _, bad := range []string{`{}`, `[]`, `{` + told + `}`, `{` + told + `,"uses":["view","view"]}`, `{` + told + `,"uses":[],"consent":"short"}`,
		`{` + told + `,"uses":[],"history_days":-1}`, `{` + told + `,"uses":[],"rankings_accounts":0}`, `{"told":{"sections":[]},"sections":[],"uses":[]}`} {
		if err := json.Unmarshal([]byte(bad), &back); err == nil {
			t.Errorf("%s taken", bad)
		}
	}
}

// L-5.10-11, L-5.10-32
func TestTelemetryStoppedIsTheUsersOwnChoice(t *testing.T) {
	first := lantern.PlanTelemetry(telemetryOffer, 30, 0, lantern.TelemetryAgreement{})
	agreed := answered(t, first, []string{"system", "play"}, []string{"view", "history"})
	after := agreed.Taking(&lantern.TelemetryEntry{Stopped: []string{"play", "history"}})
	want := lantern.TelemetryChoice{Sections: []string{"system"}, Uses: []string{"view"}}
	if !reflect.DeepEqual(after.Accepted, want) || after.Consent != agreed.Consent {
		t.Errorf("%+v", after)
	}
	if len(agreed.Accepted.Sections) != 2 || len(agreed.Accepted.Uses) != 2 {
		t.Error("the agreement it was made from changed")
	}
	if p := lantern.PlanTelemetry(telemetryOffer, 30, 0, after); p.Ask != nil {
		t.Error("asked again")
	}
	if p := lantern.PlanTelemetry(telemetryOffer, 30, 0, agreed.Ended()); p.Ask != nil || p.Send != nil {
		t.Errorf("ended: %+v", p)
	}
}

// L-5.10-4, L-5.10-16, L-5.10-18
func TestTelemetryDocumentHoldsWhatWasAgreedToAlone(t *testing.T) {
	first := lantern.PlanTelemetry(telemetryOffer, lantern.NoLimit, 0, lantern.TelemetryAgreement{})
	agreed := answered(t, first, []string{"system", "apps"}, []string{"view", "history"})
	plan := lantern.PlanTelemetry(telemetryOffer, lantern.NoLimit, 0, agreed)
	radio, system := "Radio", telemetrySystem()
	system.Extra = map[string]json.RawMessage{"serial": json.RawMessage(`"fictional"`)}
	made, err := plan.Document(telemetryApp, lantern.TelemetryContent{System: system, Apps: []lantern.TelemetryApp{},
		Homebrew: []lantern.TelemetryHomebrew{{Name: &radio}},
		Play:     &lantern.TelemetryPlay{FirstWeek: "2026-W52", LastWeek: "2026-W52"}})
	if err != nil {
		t.Fatal(err)
	}
	if !sameJSON(t, made, map[string]any{"schema": 1, "consent": agreed.Consent, "uses": []string{"view", "history"}, "history_days": nil,
		"refused": []string{"play"}, "app": map[string]any{"name": "ExampleShelf", "version": "2.7.0"},
		"system": map[string]any{"model": "switch-oled", "version": "23.0.1"}, "apps": []any{}}) {
		raw, _ := json.Marshal(made)
		t.Errorf("%s", raw)
	}
	if unread, err := plan.Document(telemetryApp, lantern.TelemetryContent{System: system}); err != nil || unread.Apps != nil {
		t.Errorf("not known is not empty: %+v %v", unread, err)
	}
	if none, err := first.Document(telemetryApp, lantern.TelemetryContent{System: system}); none != nil || err != nil {
		t.Errorf("before any agreement: %+v %v", none, err)
	}
	long := strings.Repeat("x", 65)
	var de *lantern.DocumentError
	if _, err := plan.Document(telemetryApp, lantern.TelemetryContent{System: &lantern.TelemetrySystem{Version: &long}}); !errors.As(err, &de) || !strings.Contains(de.Where, "version") {
		t.Errorf("a version of 65 bytes: %v", err)
	}
}

func TestWeeksAndConsoleIDs(t *testing.T) {
	monday := time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)
	for day, want := range map[time.Time]string{monday.Add(9 * time.Hour): "2026-W52", time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC): "2026-W53"} {
		if got := lantern.WeekOf(day); got != want {
			t.Errorf("%s: %s", day, got)
		}
	}
	for day := time.Date(2019, 12, 30, 0, 0, 0, 0, time.UTC); day.Year() < 2034; day = day.AddDate(0, 0, 7) {
		if got, ok := lantern.WeekStart(lantern.WeekOf(day)); !ok || !got.Equal(day) {
			t.Fatalf("%s: %s", day, got)
		}
	}
	for _, bad := range []string{"2026-W54", "2027-W53", "2026-W00", "2026-W52\n", "2026-12-21", ""} {
		if _, ok := lantern.WeekStart(bad); ok {
			t.Errorf("%q is a week", bad)
		}
	}
	a, b := lantern.NewConsoleID(), lantern.NewConsoleID()
	if a == b || !lantern.ConsoleIDPattern.MatchString(a) || lantern.ConsoleIDPattern.MatchString(a+"\n") {
		t.Errorf("%q, %q", a, b)
	}
}

var rankingsOffer = &lantern.HandshakeTelemetry{Sections: []string{"system", "apps", "play"}, Uses: []string{"view", "rankings"}}

// Asked again once; what they refused is not, and the number they agreed to holds again when the server comes back to it.
// L-5.10-10, L-5.10-47, L-5.10-50
func TestTelemetryALowerNumberOfAccountsIsAnotherAgreement(t *testing.T) {
	plan := func(accounts int64, a lantern.TelemetryAgreement) lantern.TelemetryPlan {
		return lantern.PlanTelemetry(rankingsOffer, lantern.NoLimit, accounts, a)
	}
	is := func(what string, got *lantern.TelemetryChoice, sections, uses []string, accounts int64) {
		t.Helper()
		if got == nil || !reflect.DeepEqual(*got, lantern.TelemetryChoice{Sections: sections, Uses: uses, RankingsAccounts: accounts}) {
			t.Errorf("%s: %+v", what, got)
		}
	}
	again := func(a lantern.TelemetryAgreement) {
		t.Helper()
		raw, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		var back lantern.TelemetryAgreement
		if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back, a) {
			t.Errorf("%s read again: %+v %v", raw, back, err)
		}
	}
	first := plan(5, lantern.TelemetryAgreement{})
	is("asked", first.Ask, []string{"system", "apps", "play"}, []string{"view", "rankings"}, 5)
	agreed := answered(t, first, []string{"system", "apps"}, []string{"view", "rankings"})
	again(agreed)
	lower := plan(3, agreed)
	is("asked again", lower.Ask, []string{}, []string{"rankings"}, 3)
	is("until they answer", lower.Send, []string{"system", "apps"}, []string{"view"}, 0)
	refused := answered(t, lower, nil, nil)
	again(refused)
	if refused.Consent != agreed.Consent || refused.Accepted.RankingsAccounts != 5 || plan(3, refused).Ask != nil || plan(4, refused).Ask != nil {
		t.Errorf("refused: %+v", refused)
	}
	is("back to 5", plan(5, refused).Send, []string{"system", "apps"}, []string{"view", "rankings"}, 5)
	is("absent, it is 1", plan(0, refused).Ask, []string{}, []string{"rankings"}, 1)
	accepted := answered(t, lower, nil, []string{"rankings"})
	if accepted.Consent == "" || accepted.Consent == agreed.Consent || plan(3, accepted).Ask != nil {
		t.Errorf("accepted: %+v", accepted)
	}
	is("accepted", plan(3, accepted).Send, []string{"system", "apps"}, []string{"view", "rankings"}, 3)
	if stopped := accepted.Without("rankings"); stopped.Accepted.RankingsAccounts != 0 || plan(1, stopped).Ask != nil {
		t.Errorf("stopped: %+v", stopped)
	}
	unknown := agreed
	unknown.Accepted.RankingsAccounts, unknown.Told.RankingsAccounts = 0, 0
	is("a number that was not kept", plan(50, unknown).Ask, []string{}, []string{"rankings"}, 50)
}

// L-5.10-45, L-5.10-48
func TestTelemetryForTheRankingsAloneIsWhatTheyRead(t *testing.T) {
	first := lantern.PlanTelemetry(rankingsOffer, lantern.NoLimit, 5, lantern.TelemetryAgreement{})
	plan := func(uses ...string) (lantern.TelemetryPlan, string) {
		a := answered(t, first, []string{"system", "apps"}, uses)
		return lantern.PlanTelemetry(rankingsOffer, lantern.NoLimit, 5, a), a.Consent
	}
	alone, _ := plan("rankings")
	both, consent := plan("view", "rankings")
	content := lantern.TelemetryContent{System: telemetrySystem(), Apps: []lantern.TelemetryApp{}}
	made, err := alone.Document(telemetryApp, content)
	if err != nil {
		t.Fatal(err)
	}
	if made.System != nil || made.Apps == nil || !slices.Equal(made.Uses, []string{"rankings"}) || made.RankingsAccounts == nil || *made.RankingsAccounts != 5 {
		t.Errorf("%+v", made)
	}
	if _, err := alone.Check(made); err != nil {
		t.Error(err)
	}
	one := int64(1)
	more, fewer, wide := *made, *made, *made
	more.System, fewer.RankingsAccounts = content.System, &one
	wide.System, wide.Consent = content.System, consent
	for what, c := range map[string]struct {
		plan     lantern.TelemetryPlan
		document *lantern.Telemetry
	}{"a section refused": {alone, &more}, "another number": {alone, &fewer}, "a section for another use": {both, &wide}} {
		if _, err := c.plan.Check(c.document); err == nil || !strings.Contains(err.Error(), "not what its user agreed to") {
			t.Errorf("%s: %v", what, err)
		}
	}
}

// On the specification's example, whose order is kept. L-6.5-1, L-6.5-2
func TestRankingOfASection(t *testing.T) {
	raw := testutil.Read(t, "examples", "v1", "sections.json")
	var found lantern.Sections
	if err := json.Unmarshal(raw, &found); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, s := range found.Sections {
		want := ""
		if s.Kind != nil && slices.Contains(lantern.RankingKinds, *s.Kind) {
			want = *s.Kind
		}
		if got := lantern.RankingOf(&s); got != want {
			t.Errorf("%s: %q, not %q", s.Title, got, want)
		}
		seen[want] = true
	}
	if !seen[""] || !seen["most-played"] || !seen["most-installed"] || lantern.RankingOf(nil) != "" {
		t.Errorf("seen: %v", seen)
	}
	later := "a-kind-to-come"
	if lantern.RankingOf(&lantern.Section{Kind: &later}) != "" {
		t.Error("a kind of a later version is one of these")
	}
	if !sameJSON(t, &found, json.RawMessage(raw)) {
		t.Error("the example changed")
	}
}
