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
	return reflect.DeepEqual(v.Sections, c.Sections) && reflect.DeepEqual(v.Uses, c.Uses) && days == c.HistoryDays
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
		if slices.Contains(c.Telemetry.Uses, "rankings") {
			continue // a use this library does not know yet: it asks nothing of it (L-5.10-4)
		}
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
		if p := lantern.PlanTelemetry(c.Telemetry, days, agreed); !c.Ask.is(p.Ask) || !c.Send.is(p.Send) {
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
		return lantern.PlanTelemetry(telemetryOffer, days, a)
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
	first := lantern.PlanTelemetry(telemetryOffer, lantern.NoLimit, lantern.TelemetryAgreement{})
	short := lantern.PlanTelemetry(telemetryOffer, 30, lantern.TelemetryAgreement{})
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
		`{` + told + `,"uses":[],"history_days":-1}`, `{"told":{"sections":[]},"sections":[],"uses":[]}`} {
		if err := json.Unmarshal([]byte(bad), &back); err == nil {
			t.Errorf("%s taken", bad)
		}
	}
}

// L-5.10-11, L-5.10-32
func TestTelemetryStoppedIsTheUsersOwnChoice(t *testing.T) {
	first := lantern.PlanTelemetry(telemetryOffer, 30, lantern.TelemetryAgreement{})
	agreed := answered(t, first, []string{"system", "play"}, []string{"view", "history"})
	after := agreed.Taking(&lantern.TelemetryEntry{Stopped: []string{"play", "history"}})
	want := lantern.TelemetryChoice{Sections: []string{"system"}, Uses: []string{"view"}}
	if !reflect.DeepEqual(after.Accepted, want) || after.Consent != agreed.Consent {
		t.Errorf("%+v", after)
	}
	if len(agreed.Accepted.Sections) != 2 || len(agreed.Accepted.Uses) != 2 {
		t.Error("the agreement it was made from changed")
	}
	if p := lantern.PlanTelemetry(telemetryOffer, 30, after); p.Ask != nil {
		t.Error("asked again")
	}
	if p := lantern.PlanTelemetry(telemetryOffer, 30, agreed.Ended()); p.Ask != nil || p.Send != nil {
		t.Errorf("ended: %+v", p)
	}
}

// L-5.10-4, L-5.10-16, L-5.10-18
func TestTelemetryDocumentHoldsWhatWasAgreedToAlone(t *testing.T) {
	first := lantern.PlanTelemetry(telemetryOffer, lantern.NoLimit, lantern.TelemetryAgreement{})
	agreed := answered(t, first, []string{"system", "apps"}, []string{"view", "history"})
	plan := lantern.PlanTelemetry(telemetryOffer, lantern.NoLimit, agreed)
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
