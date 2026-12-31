// SPDX-License-Identifier: MIT

package lantern_test

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	lantern "github.com/boreale-labs/lantern-sdk/go"
	"github.com/boreale-labs/lantern-sdk/go/internal/testutil"
)

// The services a server requires and proposes (SPEC.md § 5.12): the client's rules, on the specification's vectors
// (vectors/asks.json).

// L-5.12-6, L-5.12-7, L-5.12-8, L-5.12-13
func TestServicesVectorsOfWhatAClientDoesBeforeItAsksForACode(t *testing.T) {
	var vectors struct {
		Services []struct {
			Name   string
			Asks   json.RawMessage
			Offers []string
			Answer []string
			Screen *struct{ Required, Proposed, Optional []string }
			Pair   bool
			Agreed []string `json:"agreed_services"`
			Why    *string
		}
	}
	testutil.Vectors(t, "asks", &vectors)
	if len(vectors.Services) == 0 {
		t.Fatal("no vectors")
	}
	for _, c := range vectors.Services {
		t.Run(c.Name, func(t *testing.T) {
			plan := lantern.PlanServices(asksOf(t, c.Asks), c.Offers)
			if c.Answer != nil {
				plan = plan.Answered(c.Answer)
			}
			why := ""
			if c.Why != nil {
				why = *c.Why
			}
			var screen *struct{ Required, Proposed, Optional []string }
			if s := plan.Screen; s != nil {
				screen = &struct{ Required, Proposed, Optional []string }{s.Required, s.Proposed, s.Optional}
			}
			if !reflect.DeepEqual(screen, c.Screen) {
				t.Errorf("screen %+v, not %+v", screen, c.Screen)
			}
			if plan.Pair != c.Pair || plan.Why != why || !slices.Equal(plan.AgreedServices, c.Agreed) || (plan.AgreedServices == nil) != (c.Agreed == nil) {
				t.Errorf("pair %v, agreed %v, why %q; not %v, %v, %q", plan.Pair, plan.AgreedServices, plan.Why, c.Pair, c.Agreed, why)
			}
		})
	}
}

// L-5.10-71 is for what a client does not know: `services` it reads, and telemetry's plan goes on.
func TestServicesAreNotAMemberOfALaterVersion(t *testing.T) {
	asks := asksOf(t, json.RawMessage(`{"services": {"required": ["app_backups"], "proposed": ["saves"]}}`))
	if said := lantern.ReadAsks(asks); said.Older || len(said.Required) != 0 || len(said.Proposed) != 0 {
		t.Errorf("%+v", said)
	}
	if plan := lantern.PlanPairing(asks, []string{"system"}); !plan.Pair {
		t.Errorf("%+v", plan)
	}
	if plan := lantern.PlanServicesOf(nil, []string{"saves"}); !plan.Pair {
		t.Errorf("%+v", plan)
	}
}
