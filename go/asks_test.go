// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// What a server asks for (SPEC.md § 5.10) and where a pairing stands (§ 5.2): the client's rules, on the
// specification's vectors (vectors/asks.json).

func asksOf(t *testing.T, raw json.RawMessage) *lantern.Asks {
	t.Helper()
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var asks lantern.Asks
	if err := json.Unmarshal(raw, &asks); err != nil {
		t.Fatalf("asks %s: %v", raw, err)
	}
	return &asks
}

// screenOf is a screen as the specification's vectors write it.
func screenOf(s *lantern.AsksScreen) map[string]any {
	if s == nil {
		return nil
	}
	list := func(some []string) []any {
		out := []any{}
		for _, x := range some {
			out = append(out, x)
		}
		return out
	}
	out := map[string]any{"required": list(s.Required), "unread": list(s.Unread), "proposed": list(s.Proposed), "optional": list(s.Optional)}
	switch {
	case s.HistoryDays == lantern.NoLimit:
		out["history_days"] = nil
	case s.HistoryDays != 0:
		out["history_days"] = float64(s.HistoryDays)
	}
	if s.RankingsAccounts != 0 {
		out["rankings_accounts"] = float64(s.RankingsAccounts)
	}
	return out
}

// L-5.10-69, L-5.10-70, L-5.10-71, L-5.10-72
func TestAsksVectorsOfWhatAClientDoesBeforeItAsksForACode(t *testing.T) {
	var vectors struct {
		Pairings []struct {
			Name   string
			Asks   json.RawMessage
			Reads  []string
			Answer []string
			Screen map[string]any
			Pair   bool
			Agreed []string
			Why    *string
		}
	}
	testutil.Vectors(t, "asks", &vectors)
	if len(vectors.Pairings) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Pairings {
		t.Run(c.Name, func(t *testing.T) {
			plan := lantern.PlanPairing(asksOf(t, c.Asks), c.Reads)
			if c.Answer != nil { // an empty list: they refused
				plan = plan.Answered(c.Answer)
			} else if plan.Agreed != nil {
				t.Errorf("agreed to %v before any answer (L-5.10-7)", plan.Agreed)
			}
			why := ""
			if c.Why != nil {
				why = *c.Why
			}
			if got := screenOf(plan.Screen); !reflect.DeepEqual(got, c.Screen) {
				t.Errorf("screen %v, not %v", got, c.Screen)
			}
			if plan.Pair != c.Pair || plan.Why != why || !slices.Equal(plan.Agreed, c.Agreed) || (plan.Agreed == nil) != (c.Agreed == nil) {
				t.Errorf("pair %v, agreed %v, why %q; not %v, %v, %q", plan.Pair, plan.Agreed, plan.Why, c.Pair, c.Agreed, why)
			}
		})
	}
}

// L-5.2-19, L-5.2-20, L-5.2-21
func TestAsksVectorsOfWhatAClientShowsWhileItPolls(t *testing.T) {
	var vectors struct {
		Polls []struct {
			Name    string
			Status  int
			Body    json.RawMessage
			Counted int
			State   string
			Left    *int
		}
	}
	testutil.Vectors(t, "asks", &vectors)
	if len(vectors.Polls) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Polls {
		t.Run(c.Name, func(t *testing.T) {
			var doc any
			if string(c.Body) != "null" {
				var err error
				if doc, err = lantern.LoadJSON(c.Body, lantern.LoadOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			found := lantern.ReadPairingState(c.Status, doc, c.Counted)
			over := c.State != "waiting" && c.State != "seen"
			if found.State != c.State || found.Over() != over || !slices.Contains(lantern.PairingStates, found.State) {
				t.Errorf("%+v, not %s", found, c.State)
			}
			if (c.Left == nil) != over || (c.Left != nil && found.Left != *c.Left) || (c.Left == nil && found.Left != 0) {
				t.Errorf("left %d, not %v", found.Left, c.Left)
			}
		})
	}
}

// What is not known and not required is skipped; what is not a list requires nothing. L-5.10-71
func TestAsksReadWithoutTrust(t *testing.T) {
	if got := lantern.ReadAsks(nil); got.Older || got.Required != nil || got.Proposed != nil {
		t.Errorf("no asks: %+v", got)
	}
	if got := lantern.ReadAsks(&lantern.Asks{}); got.Older || got.Required != nil || got.Proposed != nil {
		t.Errorf("empty asks: %+v", got)
	}
	for raw, older := range map[string]bool{
		`{"sync": "all of it"}`:                      false,
		`{"sync": {"required": "wishes"}}`:           true,
		`{"sync": {"required": []}}`:                 false,
		`{"sync": {"required": null}}`:               false,
		`{"sync": {"proposed": ["wishes"]}}`:         false,
		`{"sync": {"required": {"wishes": true}}}`:   true,
		`{"sync": {"required": ["wishes"]}, "x": 1}`: true,
	} {
		if got := lantern.ReadAsks(asksOf(t, json.RawMessage(raw))); got.Older != older {
			t.Errorf("%s: older %v", raw, got.Older)
		}
	}
	// A telemetry that is not what the schema says is no handshake at all: a client reads none of it.
	var asks lantern.Asks
	if err := json.Unmarshal([]byte(`{"telemetry": {"sections": ["system", 7], "uses": ["view"], "required": "view", "proposed": [3]}}`), &asks); err == nil {
		t.Error("a telemetry of the wrong types was read")
	}
	said := lantern.ReadAsks(asksOf(t, json.RawMessage(`{"telemetry": {"sections": ["play", "system", "weather"], "uses": ["view"],
		"required": ["view", "system"], "proposed": ["play", "weather", "view"]}}`)))
	if !slices.Equal(said.Required, []string{"system", "view"}) || !slices.Equal(said.Proposed, []string{"play"}) || said.Older {
		t.Errorf("in the text's order, a choice in one list alone: %+v", said)
	}
	hello := &lantern.Handshake{Asks: asksOf(t, json.RawMessage(`{"telemetry": {"sections": ["system"], "uses": ["view"], "required": ["view"], "proposed": []}}`))}
	if plan := lantern.PlanPairingOf(hello, []string{"system"}); plan.Screen == nil || plan.Pair {
		t.Errorf("%+v", plan)
	}
	if plan := lantern.PlanPairingOf(nil, nil); !plan.Pair || plan.Screen != nil {
		t.Errorf("no handshake: %+v", plan)
	}
}

// The server's refusal says what it asks, and is a Forbidden: L-5.10-73, L-5.10-75
func TestAsksAgreementRequiredIsAForbiddenWithWhatTheServerAsks(t *testing.T) {
	body := []byte(`{"schema":1,"status":403,"code":"agreement_required","detail":"Update the app.",
		"asks":{"telemetry":{"sections":["system"],"uses":["view"],"required":["view"],"proposed":[]}}}`)
	err := lantern.NewProblemError(403, body, nil)
	if !errors.Is(err, lantern.ErrAgreementRequired) || !errors.Is(err, lantern.ErrForbidden) || errors.Is(err, lantern.ErrAccountFrozen) {
		t.Fatalf("%v", err)
	}
	if got := lantern.ReadAsks(err.Asks); !slices.Equal(got.Required, []string{"view"}) {
		t.Errorf("asks %+v", err.Asks)
	}
	if bare := lantern.NewProblemError(403, []byte(`{"schema":1,"status":403,"code":"agreement_required"}`), nil); !errors.Is(bare, lantern.ErrAgreementRequired) || bare.Asks != nil {
		t.Errorf("without asks: %+v", bare)
	}
	if other := lantern.NewProblemError(403, []byte(`{"schema":1,"status":403,"code":"forbidden"}`), nil); errors.Is(other, lantern.ErrAgreementRequired) {
		t.Error("a 403 of another code")
	}
	var not error = &lantern.NotAgreedError{Why: "older"}
	if !errors.Is(not, lantern.ErrNotAgreed) || errors.Is(not, lantern.ErrForbidden) || not.Error() == (&lantern.NotAgreedError{Why: "refused"}).Error() {
		t.Errorf("%v", not)
	}
}
